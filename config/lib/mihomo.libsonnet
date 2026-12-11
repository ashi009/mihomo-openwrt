// Intent-oriented Mihomo configuration library modeled after xrc-depot's k8s.libsonnet.
// Prototypes expose high-level routing/capture intent via `local vars = self;`
// and project onto generated Go schema structs in `mihomo_::`; `finalize`
// recursively expands `mihomo_` and drops `null` / empty `{}` (preserving
// explicit `[]`). Callers needing raw wire structs (proxies, low-level test
// fixtures) import `config/lib/api/*.libsonnet` directly.
local configApi = import 'config/lib/api/config.libsonnet';
local proxyApi = import 'config/lib/api/proxy.libsonnet';
local ruleApi = import 'config/lib/api/rule.libsonnet';

local DIRECT = 'DIRECT';
local REJECT = 'REJECT';

local healthCheckUrl = 'https://www.gstatic.com/generate_204';
local checkInterval = 300;  // seconds
local refreshInterval = 86400;  // seconds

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

local Group = {
  local vars = self,

  name: error "'name' is required",
  proxies: [],
  providers: [],
  excludeType: null,
  filter: null,

  assert std.all([std.isString(p) for p in vars.proxies]) : 'Group.proxies must contain string names',
  assert std.all([std.isString(p) for p in vars.providers]) : 'Group.providers must contain string names',

  mihomo_:: proxyApi.ProxyGroup {
    name: vars.name,
    type: 'select',
    proxies: if std.length(vars.proxies) > 0 then vars.proxies else null,
    use: if std.length(vars.providers) > 0 then vars.providers else null,
    'exclude-type': vars.excludeType,
    filter: vars.filter,
  },
};

local Fallback = Group {
  local vars = self,

  testUrl: healthCheckUrl,

  mihomo_:: super.mihomo_ {
    type: 'fallback',
    url: vars.testUrl,
    interval: checkInterval,
    lazy: false,
  },
};

local UrlTestGroup = Group {
  local vars = self,

  excludeType: 'direct',
  tolerance: 50,

  mihomo_:: super.mihomo_ {
    type: 'url-test',
    tolerance: vars.tolerance,
    url: healthCheckUrl,
    interval: checkInterval,
  },
};

local SmartGroup = Group {
  local vars = self,

  excludeType: 'direct',
  lowPriorityProviders: [],
  policyPriority: error "'policyPriority' is required",

  assert std.all([std.isString(p) for p in vars.lowPriorityProviders]) : 'SmartGroup.lowPriorityProviders must contain string names',
  local allProviders = vars.providers + vars.lowPriorityProviders,
  mihomo_:: super.mihomo_ {
    type: 'smart',
    use: if std.length(allProviders) > 0 then allProviders else null,
    'policy-priority': vars.policyPriority,
    url: healthCheckUrl,
    interval: checkInterval,
  },
};

local Subscription = {
  local vars = self,

  name: error "'name' is required",
  url: error "'url' is required",
  proxy: null,

  assert vars.proxy == null || std.isString(vars.proxy) : 'Subscription.proxy must be a string name',

  mihomo_:: proxyApi.ProxyProvider {
    type: 'http',
    url: vars.url,
    proxy: vars.proxy,
    interval: refreshInterval,
    'exclude-filter': '剩余|到期|套餐|流量|时间|官网|产品|充值',
    'health-check': proxyApi.HealthCheck {
      enable: true,
      url: healthCheckUrl,
      interval: checkInterval,
    },
    override: proxyApi.Override {
      'proxy-name': [
        proxyApi.OverrideProxyName {
          pattern: '(\\d+(?:\\.\\d+)?)(X|倍率)',
          target: '$1x',
        },
      ],
    },
  },
};

local InlineProvider = {
  local vars = self,

  name: error "'name' is required",
  nodes: [],
  prefix: null,

  assert std.length(vars.nodes) > 0 : 'inline provider ' + vars.name + ': add at least one proxy',
  mihomo_:: proxyApi.ProxyProvider {
    type: 'inline',
    payload: vars.nodes,
    'health-check': proxyApi.HealthCheck {
      enable: true,
      url: healthCheckUrl,
      interval: checkInterval,
      lazy: true,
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

  mihomo_:: ruleApi.RuleProvider {
    type: 'http',
    url: vars.url,
    interval: refreshInterval,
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

  advertiseInterfaces: [],
  advertiseRoutes: [],
  hostname: '',
  interface: 'tailscale0',
  stateDir: 'tailnet',
  authKeyFile: '',

  mihomo_:: {
    tailnet: configApi.Tailnet {
      enable: true,
      'firewall-mode': 'nftables',
      name: 'tailnet',
      hostname: vars.hostname,
      interface: vars.interface,
      'state-dir': vars.stateDir,
      'control-url': 'https://controlplane.tailscale.com',
      'auth-key-file': vars.authKeyFile,
      'accept-routes': true,
      'advertise-routes': if std.length(vars.advertiseRoutes) > 0 then vars.advertiseRoutes else null,
      'advertise-interfaces': if std.length(vars.advertiseInterfaces) > 0 then vars.advertiseInterfaces else null,
      port: 41641,
    },
    dns: {
      'fake-ip-filter': ['+.ts.net'],
      'nameserver-policy': { '+.ts.net': ['tailscale://tailnet'] },
    },
  },
};

local NativeCapture = {
  local vars = self,

  lanInterfaces: ['br-lan'],
  mtu: 1500,
  bypassCnDomains: 'cn-domain',
  bypassMatchedRules: null,
  rejectForeignUdpPorts: null,
  directUdpDestinations: null,
  sniffPureIp: false,
  sniffTlsPorts: [443],
  dashboard: true,

  local capturePolicy = configApi.CapturePolicy {
    'firewall4-managed': true,
    'source-interfaces': vars.lanInterfaces,
    sources: [],
    'dns6-sources': ['fd00::/8', 'fe80::/10'],
    ports: [22, 80, 443, 8080, 8443],
    'udp-bypass': if vars.rejectForeignUdpPorts != null then [] else [443, 8443],
    'udp-reject-outside-dns-bypass': vars.rejectForeignUdpPorts,
    'udp-bypass-destinations':
      if vars.directUdpDestinations == null then null
      else [configApi.UDPBypassDestination + d for d in vars.directUdpDestinations],
    'dns-port': 1053,
    'dns-bypass-domain-set': vars.bypassCnDomains,
    'dns-bypass-rules': vars.bypassMatchedRules,
    'fake-ip': if vars.bypassCnDomains == null then '28.0.0.0/8' else null,
    'bypass-mark': 7894,
    'bypass-gids': [7890],
    'dns-bypass-gids': [453, 7890],
  },

  mihomo_:: configApi.Config {
    'log-level': 'warning',
    'unified-delay': true,
    'external-ui': if vars.dashboard then 'ui' else null,
    'external-ui-url': if vars.dashboard then 'https://github.com/Zephyruso/zashboard/releases/latest/download/dist-no-fonts.zip' else null,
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
      'route-exclude-address-set': ['cn-ip'],
      'route-exclude-address': [
        '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8',
        '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16', '224.0.0.0/3',
      ],
      'capture-policy': capturePolicy,
    },
    dns: configApi.DNS {
      enable: true,
      listen: '0.0.0.0:1053',
      ipv6: false,
      'direct-nameserver': ['127.0.0.1:53'],
      'enhanced-mode': if vars.bypassCnDomains == null then 'fake-ip' else 'redir-host',
      'fake-ip-range': if vars.bypassCnDomains == null then '28.0.0.1/8' else null,
    },
    sniffer: if vars.bypassCnDomains == null then configApi.Sniffer { enable: false } else configApi.Sniffer {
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
  assert std.objectHas(r, 'match') || std.objectHas(r, 'set') : 'routing entry must define match or set';
  if std.objectHas(r, 'match') then
    assert std.isString(r.match) : 'routing.match must be a string group name';
    'MATCH,' + r.match
  else
    assert std.isString(r.to) : 'routing.to must be a string group name';
    'RULE-SET,%s,%s' % [r.set, r.to];

local Config = {
  local vars = self,

  apiAddress: ':9090',
  localProxyPort: null,
  domesticNameservers: ['https://doh.pub/dns-query', 'https://dns.alidns.com/dns-query'],
  remoteNameservers: null,
  bootstrapNameservers: ['tls://223.5.5.5', 'tls://223.6.6.6'],
  lanNameservers: null,
  fakeIpBypassDomains: [],
  tsNetResolver: 'system',
  excludeTunCidrs: null,
  skipSniffDomains: [],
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

  local captureGeneral = {
    [k]: captureRaw[k]
    for k in std.objectFields(captureRaw)
    if k != 'dns' && k != 'sniffer' && k != 'tun' && captureRaw[k] != null
  },

  local basePolicy =
    { '+.ts.net': vars.tsNetResolver } +
    (if vars.remoteNameservers != null then { 'rule-set:cn-domain': vars.domesticNameservers } else {}) +
    (if vars.lanNameservers != null then { '+.lan': vars.lanNameservers } else {}) +
    (if vars.tailnet != null then tailnetRaw.dns['nameserver-policy'] else {}),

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
    mode: 'rule',
    'log-level': 'info',
    'external-controller': vars.apiAddress,
    'mixed-port': vars.localProxyPort,
    'allow-lan': if vars.localProxyPort != null then true else null,
  } + captureGeneral {
    tailnet: if vars.tailnet != null then tailnetRaw.tailnet else null,
    dns: mergedDns,
    tun: mergedTun,
    sniffer: configApi.Sniffer + mergedSniffer,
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
  DIRECT:: DIRECT,
  REJECT:: REJECT,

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

  finalize:: finalize,
  manifestYaml:: manifestYaml,
}
