local configApi = import 'mihomo/config/lib/api/config.libsonnet';
local proxyApi = import 'mihomo/config/lib/api/proxy.libsonnet';
local ruleApi = import 'mihomo/config/lib/api/rule.libsonnet';

local DIRECT = 'DIRECT';
local REJECT = 'REJECT';

local defaultHealthCheckUrl = 'https://www.gstatic.com/generate_204';
local defaultCheckInterval = 300;  // seconds
local defaultRefreshInterval = 86400;  // seconds

local allowedBehaviors = ['domain', 'ipcidr', 'classical'];
local allowedFormats = ['mrs', 'yaml', 'text'];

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

local assertFields(obj, allowed, ctx) =
  local extra = std.setDiff(std.objectFields(obj), std.set(allowed));
  assert std.length(extra) == 0 : ctx + ': unknown field(s): ' + std.join(', ', extra);
  true;

local isNonEmptyString(x) = std.isString(x) && std.length(x) > 0;
local isPositiveNumber(x) = std.isNumber(x) && x > 0;
local isHttpUrl(x) =
  std.isString(x) &&
  std.length(x) > 8 &&
  (std.startsWith(x, 'http://') || std.startsWith(x, 'https://'));

local hasAnyChar(s, chars) =
  std.any([std.length(std.findSubstr(c, s)) > 0 for c in chars]);

local isBuiltin(x) = x == DIRECT || x == REJECT;
local isKind(x, kind) = std.isObject(x) && std.objectHasAll(x, 'kind_') && x.kind_ == kind;
local isGroupObj(x) = isKind(x, 'group') && std.objectHas(x, 'name') && isNonEmptyString(x.name);
local isProviderObj(x) = isKind(x, 'provider');
local isRuleSetObj(x) = isKind(x, 'ruleset');
local isTargetRef(x) = isBuiltin(x) || isGroupObj(x);
local refName(x) = if std.isObject(x) then x.name else x;

local stripSuffix(s, suffix) =
  if std.endsWith(s, suffix) then std.substr(s, 0, std.length(s) - std.length(suffix))
  else s;

local resolveRuleSetName(rs) =
  assert isRuleSetObj(rs) : 'expected a mihomo.RuleSet / DomainSet / IpSet object';
  if rs.name != null then
    assert isNonEmptyString(rs.name) && !hasAnyChar(rs.name, [' ', '\t', '\n', ',', '/']) :
           'RuleSet.name must be a non-empty identifier without whitespace, commas, or slashes';
    rs.name
  else
    assert isHttpUrl(rs.url) : 'RuleSet.url must be an http:// or https:// URL';
    local noFrag = std.split(rs.url, '#')[0];
    local noQuery = std.split(noFrag, '?')[0];
    local parts = std.split(noQuery, '/');
    local base = parts[std.length(parts) - 1];
    local stripped =
      if std.endsWith(base, '.mrs') then stripSuffix(base, '.mrs')
      else if std.endsWith(base, '.yaml') then stripSuffix(base, '.yaml')
      else if std.endsWith(base, '.yml') then stripSuffix(base, '.yml')
      else if std.endsWith(base, '.list') then stripSuffix(base, '.list')
      else base;
    assert isNonEmptyString(stripped) && !hasAnyChar(stripped, [' ', '\t', '\n', ',']) :
           'cannot derive a valid RuleSet name from URL: ' + rs.url;
    stripped;

local validateRuleSet(rs) =
  assert isRuleSetObj(rs) : 'expected a mihomo.RuleSet / DomainSet / IpSet object';
  local name = resolveRuleSetName(rs);
  assert assertFields(rs, ['name', 'url', 'behavior', 'format', 'interval'], 'RuleSet(' + name + ')');
  assert isHttpUrl(rs.url) : 'RuleSet(' + name + ').url must be an http:// or https:// URL';
  assert isPositiveNumber(rs.interval) : 'RuleSet(' + name + ').interval must be > 0';
  assert std.member(allowedBehaviors, rs.behavior) : 'RuleSet(' + name + ').behavior must be domain, ipcidr, or classical';
  assert std.member(allowedFormats, rs.format) : 'RuleSet(' + name + ').format must be mrs, yaml, or text';
  assert rs.format != 'mrs' || rs.behavior != 'classical' : 'RuleSet(' + name + '): format "mrs" only supports domain or ipcidr behavior';
  true;

local validateProvider(p, id) =
  assert isProviderObj(p) : 'Config.subscriptions[' + id + '] must be a Subscription or InlineProvider';
  assert p.name == null || p.name == id : 'Config.subscriptions[' + id + '].name must match map key "' + id + '"';
  if p.providerType_ == 'http' then
    assert assertFields(p, [
      'name', 'url', 'proxy', 'interval', 'excludeFilter',
      'healthCheckUrl', 'healthCheckInterval', 'nameRewrites',
    ], 'Subscription(' + id + ')');
    assert isHttpUrl(p.url) : 'Subscription(' + id + ').url must be an http:// or https:// URL';
    assert isPositiveNumber(p.interval) : 'Subscription(' + id + ').interval must be > 0';
    assert isHttpUrl(p.healthCheckUrl) : 'Subscription(' + id + ').healthCheckUrl must be an http:// or https:// URL';
    assert isPositiveNumber(p.healthCheckInterval) : 'Subscription(' + id + ').healthCheckInterval must be > 0';
    assert p.excludeFilter == null || std.isString(p.excludeFilter) : 'Subscription(' + id + ').excludeFilter must be a string or null';
    assert p.proxy == null || isTargetRef(p.proxy) : 'Subscription(' + id + ').proxy must be a group object or mihomo.DIRECT/REJECT';
    assert std.isArray(p.nameRewrites) : 'Subscription(' + id + ').nameRewrites must be an array';
    true
  else
    assert assertFields(p, [
      'name', 'nodes', 'prefix',
      'healthCheckUrl', 'healthCheckInterval', 'healthCheckLazy',
    ], 'InlineProvider(' + id + ')');
    assert std.isArray(p.nodes) && std.length(p.nodes) > 0 : 'InlineProvider(' + id + '): add at least one proxy node';
    assert p.prefix == null || std.isString(p.prefix) : 'InlineProvider(' + id + ').prefix must be a string or null';
    assert isHttpUrl(p.healthCheckUrl) : 'InlineProvider(' + id + ').healthCheckUrl must be an http:// or https:// URL';
    assert isPositiveNumber(p.healthCheckInterval) : 'InlineProvider(' + id + ').healthCheckInterval must be > 0';
    assert std.isBoolean(p.healthCheckLazy) : 'InlineProvider(' + id + ').healthCheckLazy must be a boolean';
    true;

local validateGroup(g) =
  assert isGroupObj(g) : 'Config.policy.groups entries must be Group / AutoGroup / FallbackGroup / UrlTestGroup / SmartGroup objects';
  assert !isBuiltin(g.name) : 'Group name must not collide with reserved target ' + g.name;
  local ctx = 'Group(' + g.name + ')';
  local allowed =
    if g.groupType_ == 'select' then
      ['name', 'proxies', 'providers', 'excludeType', 'filter', 'excludeFilter', 'emptyFallback']
    else if g.groupType_ == 'fallback' then
      ['name', 'proxies', 'providers', 'excludeType', 'filter', 'excludeFilter', 'emptyFallback', 'testUrl', 'interval', 'lazy']
    else if g.groupType_ == 'url-test' then
      ['name', 'proxies', 'providers', 'excludeType', 'filter', 'excludeFilter', 'emptyFallback', 'testUrl', 'interval', 'tolerance']
    else
      ['name', 'proxies', 'providers', 'excludeType', 'filter', 'excludeFilter', 'emptyFallback', 'testUrl', 'interval', 'tolerance', 'costRegex', 'costPower'];
  assert assertFields(g, allowed, ctx);
  assert std.isArray(g.proxies) && std.isArray(g.providers) : ctx + ': proxies and providers must be arrays';
  assert std.length(g.proxies) > 0 || std.length(g.providers) > 0 : ctx + ': must specify at least one proxy or provider';
  assert std.all([isTargetRef(p) for p in g.proxies]) : ctx + '.proxies entries must be group objects or mihomo.DIRECT/REJECT';
  assert std.all([isNonEmptyString(p) || (isProviderObj(p) && isNonEmptyString(p.name)) for p in g.providers]) :
         ctx + '.providers entries must be subscription ID strings or named provider objects';
  assert g.emptyFallback == null || isTargetRef(g.emptyFallback) : ctx + '.emptyFallback must be a group object or mihomo.DIRECT/REJECT';
  assert g.groupType_ == 'select' || (isHttpUrl(g.testUrl) && isPositiveNumber(g.interval)) :
         ctx + ': testUrl must be an http(s) URL and interval must be > 0';
  assert g.groupType_ != 'fallback' || std.isBoolean(g.lazy) : ctx + '.lazy must be a boolean';
  assert !std.objectHas(g, 'tolerance') || g.tolerance == null || (std.isNumber(g.tolerance) && g.tolerance >= 0) :
         ctx + '.tolerance must be >= 0 or null';
  true;

local validateDomainLiteral(d, ctx) =
  assert isNonEmptyString(d) : ctx + ': domain entry must be a non-empty string';
  assert !hasAnyChar(d, [' ', '\t', '\n', ',', '*']) :
         ctx + ': invalid domain entry "' + d + '" (no whitespace, commas, or wildcards)';
  local body = if std.startsWith(d, '+.') then std.substr(d, 2, std.length(d) - 2) else d;
  assert isNonEmptyString(body) && !std.startsWith(body, '.') && !std.endsWith(body, '.') :
         ctx + ': invalid domain entry "' + d + '"';
  true;

local validateRoutingEntry(r, idx) =
  local ctx = 'Policy.routing[' + idx + ']';
  assert std.isObject(r) : ctx + ' must be an object';
  assert !std.objectHas(r, 'match') : ctx + ': use Policy.otherwise instead of match';
  local hasSet = std.objectHas(r, 'set');
  local hasDomains = std.objectHas(r, 'domains');
  assert hasSet != hasDomains : ctx + ' must define exactly one of "set" or "domains"';
  assert isTargetRef(std.get(r, 'to')) : ctx + '.to must be a group object or mihomo.DIRECT/REJECT';
  if hasSet then
    assert assertFields(r, ['set', 'to', 'noResolve'], ctx);
    assert validateRuleSet(r.set);
    assert !std.objectHas(r, 'noResolve') || std.isBoolean(r.noResolve) : ctx + '.noResolve must be a boolean';
    assert !std.get(r, 'noResolve', false) || r.set.behavior == 'ipcidr' :
           ctx + '.noResolve is only allowed for ipcidr rule-sets';
    true
  else
    assert assertFields(r, ['domains', 'to'], ctx);
    assert std.isArray(r.domains) && std.length(r.domains) > 0 : ctx + '.domains must be a non-empty array';
    assert std.all([validateDomainLiteral(d, ctx) for d in r.domains]);
    true;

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

local assertNoGroupCycles(groups) =
  local names = [g.name for g in groups];
  local nameSet = std.set(names);
  local initial = {
    [g.name]: std.set([refName(p) for p in g.proxies if std.isObject(p) && std.setMember(refName(p), nameSet)])
    for g in groups
  };
  local step(reach) = {
    [n]: std.foldl(
      function(acc, child) std.setUnion(acc, reach[child]),
      reach[n],
      reach[n],
    )
    for n in names
  };
  local closure = std.foldl(function(acc, _) step(acc), std.range(0, std.length(names)), initial);
  local cyclic = [n for n in names if std.setMember(n, closure[n])];
  assert std.length(cyclic) == 0 : 'Config.policy.groups contains a reference cycle involving: ' + std.join(', ', cyclic);
  true;

local collectRuleSets(sets) =
  std.foldl(
    function(acc, rs)
      local name = resolveRuleSetName(rs);
      assert validateRuleSet(rs);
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

  mihomo_:: assert validateGroup(vars); projectGroup(vars, false),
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

  mihomo_::
    assert validateProvider(vars, if vars.name != null then vars.name else 'subscription');
    proxyApi.ProxyProvider {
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

  mihomo_::
    assert validateProvider(vars, if vars.name != null then vars.name else 'inline');
    proxyApi.ProxyProvider {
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

  mihomo_::
    assert validateRuleSet(vars);
    ruleApi.RuleProvider {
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
  local vars = self,

  kind_:: 'policy',

  groups: [],
  routing: [],
  otherwise: error "'otherwise' is required",
  domesticRuleSets: [],
  routeExcludeSets: [],
  remoteNameservers: null,
  fakeIpBypassDomains: [],
  skipSniffDomains: [],

  validate_::
    assert assertFields(vars, [
      'groups', 'routing', 'otherwise',
      'domesticRuleSets', 'routeExcludeSets',
      'remoteNameservers', 'fakeIpBypassDomains', 'skipSniffDomains',
    ], 'Policy');
    assert std.isArray(vars.groups) : 'Policy.groups must be an array';
    assert std.isArray(vars.routing) : 'Policy.routing must be an array';
    assert isTargetRef(vars.otherwise) : 'Policy.otherwise must be a group object or mihomo.DIRECT/REJECT';
    assert std.isArray(vars.domesticRuleSets) : 'Policy.domesticRuleSets must be an array';
    assert std.isArray(vars.routeExcludeSets) : 'Policy.routeExcludeSets must be an array';
    assert vars.remoteNameservers == null || std.isArray(vars.remoteNameservers) : 'Policy.remoteNameservers must be an array or null';
    assert std.isArray(vars.fakeIpBypassDomains) : 'Policy.fakeIpBypassDomains must be an array';
    assert std.isArray(vars.skipSniffDomains) : 'Policy.skipSniffDomains must be an array';
    assert std.all([validateGroup(g) for g in vars.groups]);
    assert std.all([validateRoutingEntry(vars.routing[i], i) for i in std.range(0, std.length(vars.routing) - 1)]);
    assert std.all([validateRuleSet(rs) && (assert rs.behavior == 'domain' : 'Policy.domesticRuleSets entries must have behavior "domain"'; true) for rs in vars.domesticRuleSets]);
    assert std.all([validateRuleSet(rs) && (assert rs.behavior == 'ipcidr' : 'Policy.routeExcludeSets entries must have behavior "ipcidr"'; true) for rs in vars.routeExcludeSets]);
    true,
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

  mihomo_::
    assert assertFields(vars, [
      'name', 'firewallMode', 'controlUrl', 'acceptRoutes', 'port',
      'advertiseInterfaces', 'advertiseRoutes', 'hostname', 'interface',
      'stateDir', 'authKeyFile',
    ], 'Tailnet');
    {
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

  mihomo_::
    assert assertFields(vars, [
      'lanInterfaces', 'sources', 'mtu', 'rejectForeignUdpPorts',
      'directUdpDestinations', 'sniffPureIp', 'sniffTlsPorts',
      'dashboard', 'dashboardUrl', 'dns6Sources', 'capturePorts',
      'dnsPort', 'logLevel', 'bypassDscp',
    ], 'NativeCapture');
    configApi.Config {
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
    assert assertFields(vars, [
      'policy', 'subscriptions', 'useSmart', 'mode', 'logLevel',
      'apiAddress', 'apiTlsAddress', 'localProxyPort',
      'domesticNameservers', 'bootstrapNameservers', 'remoteNameservers',
      'lanNameservers', 'tsNetResolver', 'excludeTunCidrs',
      'fakeIpBypassDomains', 'skipSniffDomains', 'capture', 'tailnet',
    ], 'Config');
    assert isKind(vars.policy, 'policy') : 'Config.policy must be a mihomo.Policy object';
    assert vars.policy.validate_;
    assert std.isObject(vars.subscriptions) : 'Config.subscriptions must be an object mapping id -> provider';
    assert std.isBoolean(vars.useSmart) : 'Config.useSmart must be a boolean';

    local subKeys = std.objectFields(vars.subscriptions);
    assert std.all([validateProvider(vars.subscriptions[id], id) for id in subKeys]);
    local subKeySet = std.set(subKeys);

    local groups = vars.policy.groups;
    local groupNames = std.set([g.name for g in groups]);
    assert std.length(groupNames) == std.length(groups) : 'Config.policy.groups contains duplicate names';
    local knownTargets = std.setUnion(groupNames, std.set([DIRECT, REJECT]));

    assert std.all([
      std.setMember(refName(p), knownTargets)
      for g in groups
      for p in g.proxies
    ]) : 'group.proxies references an unknown target not in Config.policy.groups';
    assert std.all([
      g.emptyFallback == null || std.setMember(refName(g.emptyFallback), knownTargets)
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
      std.setMember(refName(vars.subscriptions[id].proxy), knownTargets)
      for id in subKeys
    ]) : 'Subscription.proxy references an unknown target not in Config.policy.groups';
    assert std.all([
      std.setMember(refName(r.to), knownTargets)
      for r in vars.policy.routing
    ]) : 'Policy.routing target references an unknown group not in Config.policy.groups';
    assert std.setMember(refName(vars.policy.otherwise), knownTargets) :
           'Policy.otherwise references an unknown group not in Config.policy.groups';
    assert assertNoGroupCycles(groups);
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
