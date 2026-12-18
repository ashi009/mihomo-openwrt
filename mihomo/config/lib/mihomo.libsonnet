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
local isNamedRef(x) = std.isObject(x) && std.objectHas(x, 'name') && std.isString(x.name);
local isTargetRef(x) = isBuiltin(x) || isNamedRef(x);
local refName(x) = if std.isObject(x) then x.name else x;

local Group = {
  local vars = self,

  name: error "'name' is required",
  proxies: [],
  providers: [],
  excludeType: null,
  filter: null,

  assert std.all([isTargetRef(p) for p in vars.proxies]) : 'Group.proxies entries must be group/proxy objects or mihomo.DIRECT/REJECT',
  assert std.all([isNamedRef(p) for p in vars.providers]) : 'Group.providers entries must be provider objects',

  mihomo_:: proxyApi.ProxyGroup {
    name: vars.name,
    type: 'select',
    proxies: if std.length(vars.proxies) > 0 then [refName(p) for p in vars.proxies] else null,
    use: if std.length(vars.providers) > 0 then [p.name for p in vars.providers] else null,
    'exclude-type': vars.excludeType,
    filter: vars.filter,
  },
};

local FallbackGroup = Group {
  local vars = self,

  testUrl: defaultHealthCheckUrl,
  interval: defaultCheckInterval,
  lazy: false,

  mihomo_:: super.mihomo_ {
    type: 'fallback',
    url: vars.testUrl,
    interval: vars.interval,
    lazy: vars.lazy,
  },
};

local UrlTestGroup = Group {
  local vars = self,

  excludeType: 'direct',
  tolerance: 50,
  testUrl: defaultHealthCheckUrl,
  interval: defaultCheckInterval,

  mihomo_:: super.mihomo_ {
    type: 'url-test',
    tolerance: vars.tolerance,
    url: vars.testUrl,
    interval: vars.interval,
  },
};

local SmartGroup = Group {
  local vars = self,

  excludeType: 'direct',
  tolerance: null,
  costRegex: null,
  costPower: null,
  testUrl: defaultHealthCheckUrl,
  interval: defaultCheckInterval,

  mihomo_:: super.mihomo_ {
    type: 'smart',
    tolerance: vars.tolerance,
    'cost-regex': vars.costRegex,
    'cost-power': vars.costPower,
    url: vars.testUrl,
    interval: vars.interval,
  },
};

local Subscription = {
  local vars = self,

  name: error "'name' is required",
  url: error "'url' is required",
  proxy: null,
  interval: defaultRefreshInterval,
  excludeFilter: '剩余|到期|套餐|流量|时间|官网|产品|充值',
  healthCheckUrl: defaultHealthCheckUrl,
  healthCheckInterval: defaultCheckInterval,
  nameRewrites: [
    {
      pattern: '(\\d+(?:\\.\\d+)?)(X|倍率)',
      target: '$1x',
    },
  ],

  assert vars.proxy == null || isTargetRef(vars.proxy) : 'Subscription.proxy must be a group/proxy object or mihomo.DIRECT/REJECT',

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
    override: if vars.nameRewrites != null && std.length(vars.nameRewrites) > 0 then proxyApi.Override {
      'proxy-name': [proxyApi.OverrideProxyName + r for r in vars.nameRewrites],
    } else null,
  },
};

local InlineProvider = {
  local vars = self,

  name: error "'name' is required",
  nodes: [],
  prefix: null,
  healthCheckUrl: defaultHealthCheckUrl,
  healthCheckInterval: defaultCheckInterval,
  healthCheckLazy: true,

  assert std.length(vars.nodes) > 0 : 'inline provider ' + vars.name + ': add at least one proxy',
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

  url: error "'url' is required",
  behavior: 'classical',
  format: 'text',
  interval: defaultRefreshInterval,
  path: null,

  mihomo_:: ruleApi.RuleProvider {
    type: 'http',
    url: vars.url,
    interval: vars.interval,
    path: vars.path,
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

local InlineRuleSet = {
  local vars = self,

  payload: error "'payload' is required",
  behavior: 'classical',

  mihomo_:: ruleApi.RuleProvider {
    type: 'inline',
    behavior: vars.behavior,
    payload: vars.payload,
  },
};

local InlineDomainSet = InlineRuleSet {
  behavior: 'domain',
};

local FileRuleSet = {
  local vars = self,

  path: error "'path' is required",
  behavior: 'classical',
  format: 'mrs',

  mihomo_:: ruleApi.RuleProvider {
    type: 'file',
    path: vars.path,
    behavior: vars.behavior,
    format: vars.format,
  },
};

local FileDomainSet = FileRuleSet {
  behavior: 'domain',
  format: 'mrs',
};

local FileIpSet = FileRuleSet {
  behavior: 'ipcidr',
  format: 'mrs',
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
  routeExcludeSets: [],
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
      'route-exclude-address-set': if std.length(vars.routeExcludeSets) > 0 then vars.routeExcludeSets else null,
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

local renderRule(r) =
  assert std.objectHas(r, 'match') || std.objectHas(r, 'set') || std.objectHas(r, 'domainSuffix') || std.objectHas(r, 'domainWildcard') :
         'routing entry must define match, set, domainSuffix, or domainWildcard';
  if std.objectHas(r, 'match') then
    assert isTargetRef(r.match) : 'routing.match must be a group object or mihomo.DIRECT/REJECT';
    'MATCH,' + refName(r.match)
  else if std.objectHas(r, 'domainSuffix') then
    assert isTargetRef(r.to) : 'routing.to must be a group object or mihomo.DIRECT/REJECT';
    'DOMAIN-SUFFIX,%s,%s' % [r.domainSuffix, refName(r.to)]
  else if std.objectHas(r, 'domainWildcard') then
    assert isTargetRef(r.to) : 'routing.to must be a group object or mihomo.DIRECT/REJECT';
    'DOMAIN-WILDCARD,%s,%s' % [r.domainWildcard, refName(r.to)]
  else
    assert isTargetRef(r.to) : 'routing.to must be a group object or mihomo.DIRECT/REJECT';
    'RULE-SET,%s,%s' % [r.set, refName(r.to)] + (if std.get(r, 'noResolve', false) then ',no-resolve' else '');

local Config = {
  local vars = self,

  mode: 'rule',
  logLevel: 'info',
  apiAddress: ':9090',
  apiTlsAddress: null,
  localProxyPort: null,
  domesticNameservers: ['https://doh.pub/dns-query', 'https://dns.alidns.com/dns-query'],
  domesticRuleSets: [],
  remoteNameservers: null,
  bootstrapNameservers: ['tls://223.5.5.5', 'tls://223.6.6.6'],
  lanNameservers: null,
  fakeIpBypassDomains: [],
  tsNetResolver: 'system',
  excludeTunCidrs: null,
  skipSniffDomains: [],
  capture: null,
  tailnet: null,
  providers: [],
  groups: [],
  ruleSets: {},
  routing: [],

  assert std.all([isNamedRef(p) for p in vars.providers]) : 'Config.providers entries must be provider objects',
  assert std.all([isNamedRef(g) for g in vars.groups]) : 'Config.groups entries must be group objects',

  local providerNames = std.set([p.name for p in vars.providers]),
  local groupNames = std.set([g.name for g in vars.groups]),
  local knownTargets = std.setUnion(groupNames, std.set([DIRECT, REJECT])),

  assert std.length(providerNames) == std.length(vars.providers) : 'Config.providers contains duplicate names',
  assert std.length(groupNames) == std.length(vars.groups) : 'Config.groups contains duplicate names',
  assert std.all([
    std.setMember(refName(p), knownTargets)
    for g in vars.groups
    for p in std.get(g, 'proxies', [])
  ]) : 'group references an unknown proxy/group not in Config.groups',
  assert std.all([
    std.setMember(p.name, providerNames)
    for g in vars.groups
    for p in std.get(g, 'providers', [])
  ]) : 'group references an unknown provider not in Config.providers',
  assert std.all([
    std.setMember(refName(p.proxy), knownTargets)
    for p in vars.providers
    if std.get(p, 'proxy') != null
  ]) : 'provider.proxy references an unknown group not in Config.groups',
  assert std.all([
    std.objectHas(vars.ruleSets, r.set)
    for r in vars.routing
    if std.objectHas(r, 'set')
  ]) : 'routing references an unknown rule-set',
  assert std.all([
    std.setMember(refName(if std.objectHas(r, 'match') then r.match else r.to), knownTargets)
    for r in vars.routing
  ]) : 'routing references an unknown target group not in Config.groups',
  assert std.all([
    std.objectHas(vars.ruleSets, s)
    for s in vars.domesticRuleSets
  ]) : 'Config.domesticRuleSets references an unknown rule-set',
  assert vars.capture == null || std.all([std.objectHas(vars.ruleSets, s) for s in vars.capture.routeExcludeSets]) : 'NativeCapture.routeExcludeSets references an unknown rule-set',

  local captureRaw = if vars.capture != null then vars.capture.mihomo_ else {},
  local tailnetRaw = if vars.tailnet != null then vars.tailnet.mihomo_ else {},

  local captureGeneral = {
    [k]: captureRaw[k]
    for k in std.objectFields(captureRaw)
    if k != 'dns' && k != 'sniffer' && k != 'tun' && captureRaw[k] != null
  },

  local basePolicy =
    { '+.ts.net': vars.tsNetResolver } +
    (if vars.remoteNameservers != null then {
       ['rule-set:' + s]: vars.domesticNameservers
       for s in vars.domesticRuleSets
     } else {}) +
    (if vars.lanNameservers != null then { '+.lan': vars.lanNameservers } else {}),

  local baseDns = {
    enable: true,
    ipv6: true,
    'enhanced-mode': 'fake-ip',
    'fake-ip-filter': vars.fakeIpBypassDomains,
    'default-nameserver': vars.bootstrapNameservers,
    nameserver: if vars.remoteNameservers != null then vars.remoteNameservers else vars.domesticNameservers,
    'proxy-server-nameserver': if vars.remoteNameservers != null then vars.domesticNameservers else null,
    'nameserver-policy': basePolicy,
  },
  local mergedDnsBase = nonNull(baseDns) + (if vars.capture != null then nonNull(captureRaw.dns) else {}),
  local mergedDns = configApi.DNS + mergedDnsBase + (
    if vars.tailnet != null then {
      'fake-ip-filter': std.set(std.get(mergedDnsBase, 'fake-ip-filter', []) + tailnetRaw.dns['fake-ip-filter']),
      'nameserver-policy': std.get(mergedDnsBase, 'nameserver-policy', {}) + tailnetRaw.dns['nameserver-policy'],
    } else {}
  ),

  local clientSniffer = configApi.Sniffer {
    enable: true,
    'parse-pure-ip': true,
    sniff: {
      HTTP: configApi.SniffProtocol { ports: [80, '8080-8880'], 'override-destination': true },
      TLS: configApi.SniffProtocol { ports: [443, 8443], 'override-destination': true },
      QUIC: configApi.SniffProtocol { ports: [443, 8443] },
    },
    'skip-domain': if std.length(vars.skipSniffDomains) > 0 then vars.skipSniffDomains else null,
  },
  local mergedSniffer =
    if vars.capture != null then nonNull(captureRaw.sniffer) + (
      if std.length(vars.skipSniffDomains) > 0 then { 'skip-domain': vars.skipSniffDomains } else {}
    )
    else clientSniffer,

  local mergedTun =
    if vars.capture != null then captureRaw.tun
    else if vars.excludeTunCidrs != null then configApi.Tun { 'route-exclude-address': vars.excludeTunCidrs }
    else null,

  mihomo_:: configApi.Config {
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
    'proxy-providers': if std.length(vars.providers) > 0 then {
      [p.name]: p
      for p in vars.providers
    } else null,
    'proxy-groups': if std.length(vars.groups) > 0 then vars.groups else null,
    'rule-providers': if std.length(vars.ruleSets) > 0 then {
      [k]: vars.ruleSets[k]
      for k in std.objectFields(vars.ruleSets)
    } else null,
    rules: if std.length(vars.routing) > 0 then [renderRule(r) for r in vars.routing] else null,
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
  FallbackGroup:: FallbackGroup,
  UrlTestGroup:: UrlTestGroup,
  SmartGroup:: SmartGroup,
  Subscription:: Subscription,
  InlineProvider:: InlineProvider,
  RuleSet:: RuleSet,
  DomainSet:: DomainSet,
  IpSet:: IpSet,
  InlineRuleSet:: InlineRuleSet,
  InlineDomainSet:: InlineDomainSet,
  FileRuleSet:: FileRuleSet,
  FileDomainSet:: FileDomainSet,
  FileIpSet:: FileIpSet,
  Tailnet:: Tailnet,
  NativeCapture:: NativeCapture,
  Config:: Config,

  finalize:: finalize,
  manifestYaml:: manifestYaml,
}
