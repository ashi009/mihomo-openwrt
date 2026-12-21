local configApi = import 'mihomo/config/lib/api/config.libsonnet';
local proxyApi = import 'mihomo/config/lib/api/proxy.libsonnet';
local ruleApi = import 'mihomo/config/lib/api/rule.libsonnet';

local DIRECT = 'DIRECT';
local REJECT = 'REJECT';

local defaultHealthCheckUrl = 'https://www.gstatic.com/generate_204';
local defaultCheckInterval = 300;  // seconds
local defaultRefreshInterval = 86400;  // seconds

local nonNull(o) = {
  [k]: o[k]
  for k in std.objectFields(o)
  if o[k] != null
};

local isContent(b) =
  if b == null then
    false
  else if std.isObject(b) then
    std.length(b) > 0
  else
    true;

local finalize = function(a)
  if std.isArray(a) then
    [
      finalize(x)
      for x in a
      if finalize(x) != null
    ]
  else if std.isObject(a) then
    if std.objectHasAll(a, 'mihomo_') then
      finalize(a.mihomo_)
    else {
      [x]: finalize(a[x])
      for x in std.objectFields(a)
      if isContent(finalize(a[x]))
    }
  else
    a;

local isBuiltin(x) = x == DIRECT || x == REJECT;
local isKind(x, kind) = std.isObject(x) && std.objectHasAll(x, 'kind_') && x.kind_ == kind;
local isGroupObj(x) = isKind(x, 'group') && std.objectHas(x, 'name') && std.isString(x.name);
local isTargetRef(x) = isBuiltin(x) || isGroupObj(x);
local refName(x) = if std.isObject(x) then x.name else x;

local stripSuffix(s, suffix) =
  if std.endsWith(s, suffix) then std.substr(s, 0, std.length(s) - std.length(suffix))
  else s;

local resolveRuleSetName(rs) =
  if rs.name != null then
    rs.name
  else
    local noFrag = std.split(rs.url, '#')[0];
    local noQuery = std.split(noFrag, '?')[0];
    local parts = std.split(noQuery, '/');
    local base = parts[std.length(parts) - 1];
    if std.endsWith(base, '.mrs') then stripSuffix(base, '.mrs')
    else if std.endsWith(base, '.yaml') then stripSuffix(base, '.yaml')
    else if std.endsWith(base, '.yml') then stripSuffix(base, '.yml')
    else if std.endsWith(base, '.list') then stripSuffix(base, '.list')
    else base;

local renderRoutingEntry(r) =
  local target = refName(r.to);
  if std.objectHas(r, 'set') then
    ['RULE-SET,%s,%s' % [resolveRuleSetName(r.set), target] + (if std.get(r, 'noResolve', false) then ',no-resolve' else '')]
  else
    [
      if std.startsWith(d, '+.') then 'DOMAIN-SUFFIX,%s,%s' % [std.substr(d, 2, std.length(d) - 2), target]
      else 'DOMAIN,%s,%s' % [d, target]
      for d in r.domains
    ];

local routingPhase(r) =
  if std.objectHas(r, 'domains') || r.set.behavior == 'domain' then 0
  else if r.set.behavior == 'ipcidr' then 1
  else 2;

local projectGroup(g, useSmart) =
  local resolvedType =
    if g.groupType_ == 'auto' then (if useSmart then 'smart' else 'url-test')
    else g.groupType_;
  local providerNames = [if std.isString(p) then p else p.name for p in g.providers];
  proxyApi.ProxyGroup {
    name: g.name,
    type: resolvedType,
    proxies: if std.length(g.proxies) > 0 then [refName(p) for p in g.proxies] else null,
    use: if std.length(providerNames) > 0 then providerNames else null,
    'exclude-type': g.excludeType,
    filter: g.filter,
    'exclude-filter': g.excludeFilter,
    'empty-fallback': if g.emptyFallback != null then refName(g.emptyFallback) else null,
    url: if resolvedType != 'select' then g.testUrl else null,
    interval: if resolvedType != 'select' then g.interval else null,
    lazy: if resolvedType == 'fallback' then g.lazy else null,
    tolerance:
      if resolvedType == 'url-test' then (if g.tolerance != null then g.tolerance else 50)
      else if resolvedType == 'smart' then g.tolerance
      else null,
    'cost-regex': if resolvedType == 'smart' then g.costRegex else null,
    'cost-power': if resolvedType == 'smart' then g.costPower else null,
  };

local collectRuleSets(sets) =
  std.foldl(
    function(acc, rs)
      local name = resolveRuleSetName(rs);
      if std.objectHas(acc, name) then
        local prev = acc[name];
        assert prev.url == rs.url && prev.behavior == rs.behavior && prev.format == rs.format && prev.interval == rs.interval :
               'RuleSet name collision for "' + name + '": distinct definitions map to the same name';
        acc
      else
        acc { [name]: rs },
    sets,
    {},
  );

local checkRoutingEntry(r, idx) =
  local ctx = 'Policy.routing[' + idx + ']';
  assert !std.objectHas(r, 'match') : ctx + ': use Policy.otherwise instead of match';
  local hasSet = std.objectHas(r, 'set');
  local hasDomains = std.objectHas(r, 'domains');
  assert hasSet != hasDomains : ctx + ' must define exactly one of "set" or "domains"';
  assert !hasSet || !std.get(r, 'noResolve', false) || r.set.behavior == 'ipcidr' :
         ctx + '.noResolve is only allowed for ipcidr rule-sets';
  true;

local Group = {
  local vars = self,

  kind_:: 'group',
  groupType_:: 'select',

  name: error "'name' is required",
  proxies: [],
  providers: [],
  excludeType: null,
  filter: null,
  excludeFilter: null,
  emptyFallback: null,

  mihomo_:: projectGroup(vars, false),
};

local FallbackGroup = Group {
  groupType_:: 'fallback',

  testUrl: defaultHealthCheckUrl,
  interval: defaultCheckInterval,
  lazy: false,
};

local UrlTestGroup = Group {
  groupType_:: 'url-test',

  excludeType: 'direct',
  tolerance: 50,
  testUrl: defaultHealthCheckUrl,
  interval: defaultCheckInterval,
};

local SmartGroup = Group {
  groupType_:: 'smart',

  excludeType: 'direct',
  tolerance: null,
  costRegex: null,
  costPower: null,
  testUrl: defaultHealthCheckUrl,
  interval: defaultCheckInterval,
};

local AutoGroup = Group {
  groupType_:: 'auto',

  excludeType: 'direct',
  tolerance: null,
  costRegex: null,
  costPower: null,
  testUrl: defaultHealthCheckUrl,
  interval: defaultCheckInterval,
};

local Subscription = {
  local vars = self,

  kind_:: 'provider',
  providerType_:: 'http',

  name: null,
  url: error "'url' is required",
  proxy: null,
  interval: defaultRefreshInterval,
  excludeFilter: null,
  healthCheckUrl: defaultHealthCheckUrl,
  healthCheckInterval: defaultCheckInterval,
  nameRewrites: [],

  mihomo_:: proxyApi.ProxyProvider {
    type: 'http',
    url: vars.url,
    proxy: if vars.proxy != null then refName(vars.proxy) else null,
    interval: vars.interval,
    'exclude-filter': vars.excludeFilter,
    'health-check': proxyApi.HealthCheck {
      enable: true,
      url: vars.healthCheckUrl,
      interval: vars.healthCheckInterval,
    },
    override: if std.length(vars.nameRewrites) > 0 then proxyApi.Override {
      'proxy-name': [proxyApi.OverrideProxyName + r for r in vars.nameRewrites],
    } else null,
  },
};

local InlineProvider = {
  local vars = self,

  kind_:: 'provider',
  providerType_:: 'inline',

  name: null,
  nodes: [],
  prefix: null,
  healthCheckUrl: defaultHealthCheckUrl,
  healthCheckInterval: defaultCheckInterval,
  healthCheckLazy: true,

  mihomo_:: proxyApi.ProxyProvider {
    type: 'inline',
    payload: vars.nodes,
    'health-check': proxyApi.HealthCheck {
      enable: true,
      url: vars.healthCheckUrl,
      interval: vars.healthCheckInterval,
      lazy: vars.healthCheckLazy,
    },
    override: if vars.prefix != null then proxyApi.Override {
      'additional-prefix': vars.prefix,
    } else null,
  },
};

local RuleSet = {
  local vars = self,

  kind_:: 'ruleset',

  name: null,
  url: error "'url' is required",
  behavior: 'classical',
  format: 'text',
  interval: defaultRefreshInterval,

  mihomo_:: ruleApi.RuleProvider {
    type: 'http',
    url: vars.url,
    interval: vars.interval,
    behavior: vars.behavior,
    format: vars.format,
  },
};

local DomainSet = RuleSet {
  behavior: 'domain',
  format: 'mrs',
};

local IpSet = RuleSet {
  behavior: 'ipcidr',
  format: 'mrs',
};

local Policy = {
  kind_:: 'policy',

  groups: [],
  routing: [],
  otherwise: error "'otherwise' is required",
  domesticRuleSets: [],
  routeExcludeSets: [],
  remoteNameservers: null,
  fakeIpBypassDomains: [],
  skipSniffDomains: [],
};

local Tailnet = {
  local vars = self,

  name: 'tailnet',
  firewallMode: 'nftables',
  controlUrl: 'https://controlplane.tailscale.com',
  acceptRoutes: true,
  port: 41641,
  advertiseInterfaces: [],
  advertiseRoutes: [],
  hostname: '',
  interface: 'tailscale0',
  stateDir: 'tailnet',
  authKeyFile: '',

  mihomo_:: {
    tailnet: configApi.Tailnet {
      enable: true,
      'firewall-mode': vars.firewallMode,
      name: vars.name,
      hostname: vars.hostname,
      interface: vars.interface,
      'state-dir': vars.stateDir,
      'control-url': vars.controlUrl,
      'auth-key-file': vars.authKeyFile,
      'accept-routes': vars.acceptRoutes,
      'advertise-routes': if std.length(vars.advertiseRoutes) > 0 then vars.advertiseRoutes else null,
      'advertise-interfaces': if std.length(vars.advertiseInterfaces) > 0 then vars.advertiseInterfaces else null,
      port: vars.port,
    },
    dns: {
      'fake-ip-filter': ['+.ts.net'],
      'nameserver-policy': { '+.ts.net': ['tailscale://' + vars.name] },
    },
  },
};

local NativeCapture = {
  local vars = self,

  lanInterfaces: ['br-lan'],
  sources: [],
  mtu: 1500,
  rejectForeignUdpPorts: null,
  directUdpDestinations: null,
  sniffPureIp: false,
  sniffTlsPorts: [443],
  dashboard: true,
  dashboardUrl: 'https://github.com/Zephyruso/zashboard/releases/latest/download/dist-no-fonts.zip',
  dns6Sources: ['fd00::/8', 'fe80::/10'],
  capturePorts: [22, 80, 443, 8080, 8443],
  dnsPort: 1053,
  logLevel: 'warning',
  bypassDscp: [4],

  local capturePolicy = configApi.CapturePolicy {
    'firewall4-managed': true,
    'source-interfaces': vars.lanInterfaces,
    sources: vars.sources,
    'dns6-sources': vars.dns6Sources,
    ports: vars.capturePorts,
    'udp-bypass': if vars.rejectForeignUdpPorts != null then [] else [443, 8443],
    'udp-reject-outside-dns-bypass': vars.rejectForeignUdpPorts,
    'udp-bypass-destinations':
      if vars.directUdpDestinations == null then null
      else [configApi.UDPBypassDestination + d for d in vars.directUdpDestinations],
    'dns-port': vars.dnsPort,
    'dns-bypass-rules': true,
    'bypass-mark': 7894,
    'bypass-gids': [7890],
    'dns-bypass-gids': [453, 7890],
    'bypass-dscp': if std.length(vars.bypassDscp) > 0 then vars.bypassDscp else null,
  },

  mihomo_:: configApi.Config {
    'log-level': vars.logLevel,
    'unified-delay': true,
    'external-ui': if vars.dashboard then 'ui' else null,
    'external-ui-url': if vars.dashboard then vars.dashboardUrl else null,
    tun: configApi.Tun {
      enable: true,
      device: 'mihomo0',
      stack: 'system',
      mtu: vars.mtu,
      'auto-route': true,
      'auto-redirect': true,
      'auto-detect-interface': false,
      'iproute2-table-index': 100,
      'iproute2-rule-index': 5206,
      'auto-redirect-input-mark': 7892,
      'auto-redirect-output-mark': 7894,
      'include-interface': vars.lanInterfaces,
      'inet6-address': [],
      'dns-hijack': [],
      'route-exclude-address': [
        '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8',
        '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16', '224.0.0.0/3',
      ],
      'capture-policy': capturePolicy,
    },
    dns: configApi.DNS {
      enable: true,
      listen: '0.0.0.0:' + vars.dnsPort,
      ipv6: false,
      'direct-nameserver': ['127.0.0.1:53'],
      'enhanced-mode': 'redir-host',
    },
    sniffer: configApi.Sniffer {
      enable: true,
      'sniff-dns-collision': true,
      'force-dns-mapping': false,
      'parse-pure-ip': vars.sniffPureIp,
      sniff: {
        TLS: configApi.SniffProtocol { ports: vars.sniffTlsPorts, 'override-destination': true },
      },
    },
  },
};

local Config = {
  local vars = self,

  policy: error "'policy' is required",
  subscriptions: {},
  useSmart: false,
  mode: 'rule',
  logLevel: 'info',
  apiAddress: ':9090',
  apiTlsAddress: null,
  localProxyPort: null,
  domesticNameservers: ['https://doh.pub/dns-query', 'https://dns.alidns.com/dns-query'],
  bootstrapNameservers: ['tls://223.5.5.5', 'tls://223.6.6.6'],
  remoteNameservers: null,
  lanNameservers: null,
  tsNetResolver: 'system',
  excludeTunCidrs: null,
  fakeIpBypassDomains: [],
  skipSniffDomains: [],
  capture: null,
  tailnet: null,

  mihomo_::
    local subKeys = std.objectFields(vars.subscriptions);
    local subKeySet = std.set(subKeys);
    assert std.all([
      vars.subscriptions[id].name == null || vars.subscriptions[id].name == id
      for id in subKeys
    ]) : 'Config.subscriptions provider name must match its map key';

    local groups = vars.policy.groups;
    local groupNames = std.set([g.name for g in groups]);
    assert std.length(groupNames) == std.length(groups) : 'Config.policy.groups contains duplicate names';
    local knownTargets = std.setUnion(groupNames, std.set([DIRECT, REJECT]));

    assert std.all([
      isTargetRef(p) && std.setMember(refName(p), knownTargets)
      for g in groups
      for p in g.proxies
    ]) : 'group.proxies references an unknown target not in Config.policy.groups';
    assert std.all([
      g.emptyFallback == null || (isTargetRef(g.emptyFallback) && std.setMember(refName(g.emptyFallback), knownTargets))
      for g in groups
    ]) : 'group.emptyFallback references an unknown target not in Config.policy.groups';
    assert std.all([
      std.setMember(if std.isString(p) then p else p.name, subKeySet)
      for g in groups
      for p in g.providers
    ]) : 'group.providers references an unknown provider not in Config.subscriptions';
    assert std.all([
      vars.subscriptions[id].providerType_ != 'http' ||
      vars.subscriptions[id].proxy == null ||
      (isTargetRef(vars.subscriptions[id].proxy) && std.setMember(refName(vars.subscriptions[id].proxy), knownTargets))
      for id in subKeys
    ]) : 'Subscription.proxy references an unknown target not in Config.policy.groups';
    assert std.all([checkRoutingEntry(vars.policy.routing[i], i) for i in std.range(0, std.length(vars.policy.routing) - 1)]);
    assert std.all([
      isTargetRef(r.to) && std.setMember(refName(r.to), knownTargets)
      for r in vars.policy.routing
    ]) : 'Policy.routing target references an unknown group not in Config.policy.groups';
    assert isTargetRef(vars.policy.otherwise) && std.setMember(refName(vars.policy.otherwise), knownTargets) :
           'Policy.otherwise references an unknown group not in Config.policy.groups';
    assert std.all([rs.behavior == 'domain' for rs in vars.policy.domesticRuleSets]) :
           'Policy.domesticRuleSets entries must have behavior "domain"';
    assert std.all([rs.behavior == 'ipcidr' for rs in vars.policy.routeExcludeSets]) :
           'Policy.routeExcludeSets entries must have behavior "ipcidr"';
    assert vars.useSmart || std.all([g.groupType_ != 'smart' for g in groups]) :
           'SmartGroup is not supported when Config.useSmart is false (use AutoGroup for portable profiles)';

    local phases = [routingPhase(r) for r in vars.policy.routing];
    assert vars.capture == null || phases == std.sort(phases) :
           'Native capture requires two-phase routing: all domain rules/sets must precede ipcidr/classical rules';

    local collectedSets = collectRuleSets(
      [r.set for r in vars.policy.routing if std.objectHas(r, 'set')] +
      vars.policy.domesticRuleSets +
      vars.policy.routeExcludeSets
    );
    local domesticSetNames = [resolveRuleSetName(rs) for rs in vars.policy.domesticRuleSets];
    local routeExcludeSetNames = [resolveRuleSetName(rs) for rs in vars.policy.routeExcludeSets];

    local effectiveRemoteNs = if vars.remoteNameservers != null then vars.remoteNameservers else vars.policy.remoteNameservers;
    local effectiveFakeIpBypass = std.set(vars.fakeIpBypassDomains + vars.policy.fakeIpBypassDomains);
    local effectiveSkipSniff = vars.skipSniffDomains + vars.policy.skipSniffDomains;

    local captureRaw = if vars.capture != null then vars.capture.mihomo_ else {};
    local tailnetRaw = if vars.tailnet != null then vars.tailnet.mihomo_ else {};

    local captureGeneral = {
      [k]: captureRaw[k]
      for k in std.objectFields(captureRaw)
      if k != 'dns' && k != 'sniffer' && k != 'tun' && captureRaw[k] != null
    };

    local basePolicy =
      { '+.ts.net': vars.tsNetResolver } +
      (if effectiveRemoteNs != null then {
         ['rule-set:' + s]: vars.domesticNameservers
         for s in domesticSetNames
       } else {}) +
      (if vars.lanNameservers != null then { '+.lan': vars.lanNameservers } else {});

    local baseDns = {
      enable: true,
      ipv6: true,
      'enhanced-mode': 'fake-ip',
      'fake-ip-filter': effectiveFakeIpBypass,
      'default-nameserver': vars.bootstrapNameservers,
      nameserver: if effectiveRemoteNs != null then effectiveRemoteNs else vars.domesticNameservers,
      'proxy-server-nameserver': if effectiveRemoteNs != null then vars.domesticNameservers else null,
      'nameserver-policy': basePolicy,
    };
    local mergedDnsBase = nonNull(baseDns) + (if vars.capture != null then nonNull(captureRaw.dns) else {});
    local mergedDns = configApi.DNS + mergedDnsBase + (
      if vars.tailnet != null then {
        'fake-ip-filter': std.set(std.get(mergedDnsBase, 'fake-ip-filter', []) + tailnetRaw.dns['fake-ip-filter']),
        'nameserver-policy': std.get(mergedDnsBase, 'nameserver-policy', {}) + tailnetRaw.dns['nameserver-policy'],
      } else {}
    );

    local clientSniffer = configApi.Sniffer {
      enable: true,
      'parse-pure-ip': true,
      sniff: {
        HTTP: configApi.SniffProtocol { ports: [80, '8080-8880'], 'override-destination': true },
        TLS: configApi.SniffProtocol { ports: [443, 8443], 'override-destination': true },
        QUIC: configApi.SniffProtocol { ports: [443, 8443] },
      },
      'skip-domain': if std.length(effectiveSkipSniff) > 0 then effectiveSkipSniff else null,
    };
    local mergedSniffer =
      if vars.capture != null then nonNull(captureRaw.sniffer) + (
        if std.length(effectiveSkipSniff) > 0 then { 'skip-domain': effectiveSkipSniff } else {}
      )
      else clientSniffer;

    local mergedTun =
      if vars.capture != null then captureRaw.tun {
        'route-exclude-address-set': if std.length(routeExcludeSetNames) > 0 then routeExcludeSetNames else null,
      }
      else if vars.excludeTunCidrs != null then configApi.Tun { 'route-exclude-address': vars.excludeTunCidrs }
      else null;

    local renderedRules =
      std.flattenArrays([renderRoutingEntry(r) for r in vars.policy.routing]) +
      ['MATCH,' + refName(vars.policy.otherwise)];

    configApi.Config {
      mode: vars.mode,
      'log-level': vars.logLevel,
      'external-controller': vars.apiAddress,
      'external-controller-tls': vars.apiTlsAddress,
      'mixed-port': vars.localProxyPort,
      'allow-lan': if vars.localProxyPort != null then true else null,
    } + captureGeneral {
      tailnet: if vars.tailnet != null then tailnetRaw.tailnet else null,
      dns: mergedDns,
      tun: mergedTun,
      sniffer: configApi.Sniffer + mergedSniffer,
      'proxy-providers': if std.length(subKeys) > 0 then vars.subscriptions else null,
      'proxy-groups': if std.length(groups) > 0 then [projectGroup(g, vars.useSmart) for g in groups] else null,
      'rule-providers': if std.length(collectedSets) > 0 then collectedSets else null,
      rules: renderedRules,
    },
};

local manifestYaml(a) = std.manifestYamlDoc(
  finalize(a),
  indent_array_in_object=true,
  quote_keys=false,
);

{
  DIRECT:: DIRECT,
  REJECT:: REJECT,

  Group:: Group,
  AutoGroup:: AutoGroup,
  FallbackGroup:: FallbackGroup,
  UrlTestGroup:: UrlTestGroup,
  SmartGroup:: SmartGroup,
  Subscription:: Subscription,
  InlineProvider:: InlineProvider,
  RuleSet:: RuleSet,
  DomainSet:: DomainSet,
  IpSet:: IpSet,
  Policy:: Policy,
  Tailnet:: Tailnet,
  NativeCapture:: NativeCapture,
  Config:: Config,

  finalize:: finalize,
  manifestYaml:: manifestYaml,
}
