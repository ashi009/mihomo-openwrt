// Declarative Mihomo configuration library modeled after xrc-depot's k8s.libsonnet.
// High-level prototypes define semantic fields via `local vars = self;` and
// project onto generated Go schema objects in `mihomo_::`, then `finalize`
// recursively expands `mihomo_` and drops `null` / empty `{}` (preserving
// explicit `[]`).
local configApi = import 'api/config.libsonnet';
local proxyApi = import 'api/proxy.libsonnet';
local ruleApi = import 'api/rule.libsonnet';

local healthCheckUrl = 'https://www.gstatic.com/generate_204';
local checkInterval = 300;  // seconds
local refreshInterval = 86400;  // seconds

local ref(p) = if std.isString(p) then p else p.name;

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

local Group = {
  local vars = self,

  name: error "'name' is required",
  proxies: [],
  providers: [],
  includeAll: false,
  excludeType: null,
  filter: null,

  mihomo_:: proxyApi.ProxyGroup {
    name: vars.name,
    type: 'select',
    proxies: if std.length(vars.proxies) > 0 then [ref(p) for p in vars.proxies] else null,
    use: if std.length(vars.providers) > 0 then [ref(p) for p in vars.providers] else null,
    'include-all': if vars.includeAll then true else null,
    'exclude-type': vars.excludeType,
    filter: vars.filter,
  },
};

local Fallback = Group {
  local vars = self,

  testUrl: healthCheckUrl,
  interval: checkInterval,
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
  testUrl: healthCheckUrl,
  interval: checkInterval,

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
  lowPriorityProviders: [],
  policyPriority: error "'policyPriority' is required",
  testUrl: healthCheckUrl,
  interval: checkInterval,

  local allProviders = vars.providers + vars.lowPriorityProviders,
  mihomo_:: super.mihomo_ {
    type: 'smart',
    use: if std.length(allProviders) > 0 then [ref(p) for p in allProviders] else null,
    'policy-priority': vars.policyPriority,
    url: vars.testUrl,
    interval: vars.interval,
  },
};

local Subscription = {
  local vars = self,

  name: error "'name' is required",
  url: error "'url' is required",
  proxy: null,
  interval: refreshInterval,
  excludeFilter: '剩余|到期|套餐|流量|时间|官网|产品|充值',
  healthCheckUrl: healthCheckUrl,
  checkInterval: checkInterval,
  proxyNameOverrides: [{ pattern: '(\\d+(?:\\.\\d+)?)(X|倍率)', target: '$1x' }],

  mihomo_:: proxyApi.ProxyProvider {
    type: 'http',
    url: vars.url,
    proxy: if vars.proxy != null then ref(vars.proxy) else null,
    interval: vars.interval,
    'exclude-filter': vars.excludeFilter,
    'health-check': proxyApi.HealthCheck {
      enable: true,
      url: vars.healthCheckUrl,
      interval: vars.checkInterval,
    },
    override: if std.length(vars.proxyNameOverrides) > 0 then proxyApi.Override {
      'proxy-name': [
        proxyApi.OverrideProxyName { pattern: o.pattern, target: o.target }
        for o in vars.proxyNameOverrides
      ],
    } else null,
  },
};

local InlineProvider = {
  local vars = self,

  name: error "'name' is required",
  nodes: [],
  prefix: null,
  healthCheckUrl: healthCheckUrl,
  checkInterval: checkInterval,
  lazy: true,

  assert std.length(vars.nodes) > 0 : 'inline provider ' + vars.name + ': add at least one proxy',
  mihomo_:: proxyApi.ProxyProvider {
    type: 'inline',
    payload: vars.nodes,
    'health-check': proxyApi.HealthCheck {
      enable: true,
      url: vars.healthCheckUrl,
      interval: vars.checkInterval,
      lazy: vars.lazy,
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
  interval: refreshInterval,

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

local Tailnet = {
  local vars = self,

  enable: true,
  firewallMode: 'nftables',
  name: 'tailnet',
  hostname: '',
  interface: 'tailscale0',
  stateDir: 'tailnet',
  controlUrl: 'https://controlplane.tailscale.com',
  authKeyFile: '',
  acceptRoutes: true,
  advertiseRoutes: [],
  advertiseInterfaces: [],
  port: 41641,

  mihomo_:: {
    tailnet: configApi.Tailnet {
      enable: vars.enable,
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
  mtu: 1500,
  dnsBypassDomainSet: 'cn-domain',
  logLevel: 'warning',
  unifiedDelay: true,
  externalUi: 'ui',
  externalUiUrl: 'https://github.com/Zephyruso/zashboard/releases/latest/download/dist-no-fonts.zip',
  tun: {},
  capturePolicy: {},
  dns: {},
  sniffer: {},
  extra: {},

  local builtCapturePolicy = configApi.CapturePolicy {
    'firewall4-managed': true,
    'source-interfaces': vars.lanInterfaces,
    sources: [],
    'dns6-sources': ['fd00::/8', 'fe80::/10'],
    ports: [22, 80, 443, 8080, 8443],
    'udp-bypass': [443, 8443],
    'dns-port': 1053,
    'bypass-mark': 7894,
    'bypass-gids': [7890],
    'dns-bypass-gids': [453, 7890],
  } + (
    if vars.dnsBypassDomainSet == null then { 'fake-ip': '28.0.0.0/8' }
    else { 'dns-bypass-domain-set': vars.dnsBypassDomainSet }
  ) + vars.capturePolicy,

  local builtTun = configApi.Tun {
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
    'route-exclude-address-set': ['cn-ip'],
    'route-exclude-address': [
      '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8',
      '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16', '224.0.0.0/3',
    ],
    'capture-policy': builtCapturePolicy,
  } + vars.tun,

  local builtDns = configApi.DNS {
    enable: true,
    listen: '0.0.0.0:1053',
    ipv6: false,
    'direct-nameserver': ['127.0.0.1:53'],
  } + (
    if vars.dnsBypassDomainSet == null then { 'enhanced-mode': 'fake-ip', 'fake-ip-range': '28.0.0.1/8' }
    else { 'enhanced-mode': 'redir-host' }
  ) + vars.dns,

  local builtSniffer = (
    if vars.dnsBypassDomainSet == null then configApi.Sniffer { enable: false }
    else configApi.Sniffer {
      enable: true,
      'sniff-dns-collision': true,
      'force-dns-mapping': false,
      'parse-pure-ip': false,
      sniff: { TLS: configApi.SniffProtocol { ports: [443], 'override-destination': true } },
    }
  ) + vars.sniffer,

  mihomo_:: configApi.Config {
    'log-level': vars.logLevel,
    'unified-delay': vars.unifiedDelay,
    'external-ui': vars.externalUi,
    'external-ui-url': vars.externalUiUrl,
    tun: builtTun,
    dns: builtDns,
    sniffer: builtSniffer,
  } + vars.extra,
};

local renderRule(r) =
  if std.objectHas(r, 'match') then 'MATCH,' + ref(r.match)
  else 'RULE-SET,%s,%s' % [r.set, ref(r.to)];

local Config = {
  local vars = self,

  general: {},
  dns: {},
  tun: {},
  sniffer: {},
  capture: null,
  tailnet: null,
  providers: {},
  groups: [],
  ruleSets: {},
  routing: [],

  assert std.all([
    std.objectHas(vars.ruleSets, r.set)
    for r in vars.routing
    if std.objectHas(r, 'set')
  ]) : 'routing references an unknown rule-set',

  local captureRaw = if vars.capture != null then vars.capture.mihomo_ else {},
  local tailnetRaw = if vars.tailnet != null then vars.tailnet.mihomo_ else {},

  local nonNull(o) = {
    [k]: o[k]
    for k in std.objectFields(o)
    if o[k] != null
  },

  local captureGeneral = {
    [k]: captureRaw[k]
    for k in std.objectFields(captureRaw)
    if k != 'dns' && k != 'sniffer' && k != 'tun' && captureRaw[k] != null
  },

  local mergedDnsBase = nonNull(vars.dns) + (if vars.capture != null then nonNull(captureRaw.dns) else {}),
  local mergedDns = configApi.DNS + mergedDnsBase + (
    if vars.tailnet != null then {
      'fake-ip-filter': std.set(std.get(mergedDnsBase, 'fake-ip-filter', []) + tailnetRaw.dns['fake-ip-filter']),
      'nameserver-policy': std.get(mergedDnsBase, 'nameserver-policy', {}) + tailnetRaw.dns['nameserver-policy'],
    } else {}
  ),

  local mergedTun = (if vars.capture != null then nonNull(captureRaw.tun) else {}) + nonNull(vars.tun),
  local mergedSniffer = nonNull(vars.sniffer) + (if vars.capture != null then nonNull(captureRaw.sniffer) else {}),

  mihomo_:: configApi.Config + vars.general + captureGeneral {
    tailnet: if vars.tailnet != null then tailnetRaw.tailnet else null,
    dns: mergedDns,
    tun: if std.length(mergedTun) > 0 then configApi.Tun + mergedTun else null,
    sniffer: if std.length(mergedSniffer) > 0 then configApi.Sniffer + mergedSniffer else null,
    'proxy-providers': if std.length(vars.providers) > 0 then {
      [k]: vars.providers[k]
      for k in std.objectFields(vars.providers)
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
  Group:: Group,
  Fallback:: Fallback,
  UrlTestGroup:: UrlTestGroup,
  SmartGroup:: SmartGroup,
  Subscription:: Subscription,
  InlineProvider:: InlineProvider,
  RuleSet:: RuleSet,
  DomainSet:: DomainSet,
  IpSet:: IpSet,
  InlineRuleSet:: InlineRuleSet,
  Tailnet:: Tailnet,
  NativeCapture:: NativeCapture,
  Config:: Config,

  VlessProxy:: proxyApi.VlessProxy,
  Hysteria2Proxy:: proxyApi.Hysteria2Proxy,
  SniffProtocol:: configApi.SniffProtocol,
  UDPBypassDestination:: configApi.UDPBypassDestination,

  finalize:: finalize,
  manifestYaml:: manifestYaml,
}
