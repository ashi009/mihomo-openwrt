// Declarative Mihomo configuration library modeled after xrc-depot's k8s.libsonnet.
// High-level prototypes expose camelCase fields via `local vars = self;` and
// project onto generated Go schema objects in `mihomo_::`. Kebab-case wire keys
// remain strictly inside `mihomo_::`; `finalize` recursively expands `mihomo_`
// and drops `null` / empty `{}` (preserving explicit `[]`).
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
  includeAll: false,
  excludeType: null,
  filter: null,

  assert std.all([std.isString(p) for p in vars.proxies]) : 'Group.proxies must contain string names',
  assert std.all([std.isString(p) for p in vars.providers]) : 'Group.providers must contain string names',

  mihomo_:: proxyApi.ProxyGroup {
    name: vars.name,
    type: 'select',
    proxies: if std.length(vars.proxies) > 0 then vars.proxies else null,
    use: if std.length(vars.providers) > 0 then vars.providers else null,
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

  assert std.all([std.isString(p) for p in vars.lowPriorityProviders]) : 'SmartGroup.lowPriorityProviders must contain string names',
  local allProviders = vars.providers + vars.lowPriorityProviders,
  mihomo_:: super.mihomo_ {
    type: 'smart',
    use: if std.length(allProviders) > 0 then allProviders else null,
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

  assert vars.proxy == null || std.isString(vars.proxy) : 'Subscription.proxy must be a string name',

  mihomo_:: proxyApi.ProxyProvider {
    type: 'http',
    url: vars.url,
    proxy: vars.proxy,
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

local VlessProxy = {
  local vars = self,

  name: error "'name' is required",
  server: error "'server' is required",
  port: error "'port' is required",
  uuid: error "'uuid' is required",
  network: null,
  tls: null,
  serverName: null,
  flow: null,
  clientFingerprint: null,
  skipCertVerify: null,
  udp: null,
  packetEncoding: null,
  alpn: null,

  mihomo_:: proxyApi.VlessProxy {
    name: vars.name,
    server: vars.server,
    port: vars.port,
    uuid: vars.uuid,
    network: vars.network,
    tls: vars.tls,
    servername: vars.serverName,
    flow: vars.flow,
    'client-fingerprint': vars.clientFingerprint,
    'skip-cert-verify': vars.skipCertVerify,
    udp: vars.udp,
    'packet-encoding': vars.packetEncoding,
    alpn: vars.alpn,
  },
};

local Hysteria2Proxy = {
  local vars = self,

  name: error "'name' is required",
  server: error "'server' is required",
  port: null,
  password: null,
  obfs: null,
  obfsPassword: null,
  sni: null,
  skipCertVerify: null,

  mihomo_:: proxyApi.Hysteria2Proxy {
    name: vars.name,
    server: vars.server,
    port: vars.port,
    password: vars.password,
    obfs: vars.obfs,
    'obfs-password': vars.obfsPassword,
    sni: vars.sni,
    'skip-cert-verify': vars.skipCertVerify,
  },
};

local DNS = {
  local vars = self,

  enable: true,
  ipv6: null,
  useHosts: null,
  listen: null,
  enhancedMode: null,
  fakeIpRange: null,
  fakeIpFilter: null,
  defaultNameserver: null,
  nameserver: null,
  directNameserver: null,
  proxyServerNameserver: null,
  nameserverPolicy: null,

  mihomo_:: configApi.DNS {
    enable: vars.enable,
    ipv6: vars.ipv6,
    'use-hosts': vars.useHosts,
    listen: vars.listen,
    'enhanced-mode': vars.enhancedMode,
    'fake-ip-range': vars.fakeIpRange,
    'fake-ip-filter': vars.fakeIpFilter,
    'default-nameserver': vars.defaultNameserver,
    nameserver: vars.nameserver,
    'direct-nameserver': vars.directNameserver,
    'proxy-server-nameserver': vars.proxyServerNameserver,
    'nameserver-policy': vars.nameserverPolicy,
  },
};

local SniffProtocol = {
  local vars = self,

  ports: null,
  overrideDestination: null,

  mihomo_:: configApi.SniffProtocol {
    ports: vars.ports,
    'override-destination': vars.overrideDestination,
  },
};

local Sniffer = {
  Protocol:: SniffProtocol,

  local vars = self,

  enable: true,
  sniffDnsCollision: null,
  forceDnsMapping: null,
  parsePureIp: null,
  skipDomain: null,
  sniff: null,

  mihomo_:: configApi.Sniffer {
    enable: vars.enable,
    'sniff-dns-collision': vars.sniffDnsCollision,
    'force-dns-mapping': vars.forceDnsMapping,
    'parse-pure-ip': vars.parsePureIp,
    'skip-domain': vars.skipDomain,
    sniff: vars.sniff,
  },
};

local UDPBypassDestination = {
  local vars = self,

  prefix: error "'prefix' is required",
  port: null,

  mihomo_:: configApi.UDPBypassDestination {
    prefix: vars.prefix,
    port: vars.port,
  },
};

local CapturePolicy = {
  local vars = self,

  firewall4Managed: null,
  sourceInterfaces: null,
  sources: null,
  dns6Sources: null,
  ports: null,
  udpBypass: null,
  udpRejectOutsideDnsBypass: null,
  udpBypassDestinations: null,
  dnsPort: null,
  dnsBypassDomainSet: null,
  dnsBypassRules: null,
  fakeIp: null,
  bypassMark: null,
  bypassGids: null,
  dnsBypassGids: null,

  mihomo_:: configApi.CapturePolicy {
    'firewall4-managed': vars.firewall4Managed,
    'source-interfaces': vars.sourceInterfaces,
    sources: vars.sources,
    'dns6-sources': vars.dns6Sources,
    ports: vars.ports,
    'udp-bypass': vars.udpBypass,
    'udp-reject-outside-dns-bypass': vars.udpRejectOutsideDnsBypass,
    'udp-bypass-destinations': vars.udpBypassDestinations,
    'dns-port': vars.dnsPort,
    'dns-bypass-domain-set': vars.dnsBypassDomainSet,
    'dns-bypass-rules': vars.dnsBypassRules,
    'fake-ip': vars.fakeIp,
    'bypass-mark': vars.bypassMark,
    'bypass-gids': vars.bypassGids,
    'dns-bypass-gids': vars.dnsBypassGids,
  },
};

local Tun = {
  local vars = self,

  enable: null,
  device: null,
  stack: null,
  mtu: null,
  autoRoute: null,
  autoRedirect: null,
  autoDetectInterface: null,
  iproute2TableIndex: null,
  iproute2RuleIndex: null,
  autoRedirectInputMark: null,
  autoRedirectOutputMark: null,
  includeInterface: null,
  inet6Address: null,
  dnsHijack: null,
  routeExcludeAddress: null,
  routeExcludeAddressSet: null,
  capturePolicy: null,

  mihomo_:: configApi.Tun {
    enable: vars.enable,
    device: vars.device,
    stack: vars.stack,
    mtu: vars.mtu,
    'auto-route': vars.autoRoute,
    'auto-redirect': vars.autoRedirect,
    'auto-detect-interface': vars.autoDetectInterface,
    'iproute2-table-index': vars.iproute2TableIndex,
    'iproute2-rule-index': vars.iproute2RuleIndex,
    'auto-redirect-input-mark': vars.autoRedirectInputMark,
    'auto-redirect-output-mark': vars.autoRedirectOutputMark,
    'include-interface': vars.includeInterface,
    'inet6-address': vars.inet6Address,
    'dns-hijack': vars.dnsHijack,
    'route-exclude-address': vars.routeExcludeAddress,
    'route-exclude-address-set': vars.routeExcludeAddressSet,
    'capture-policy': vars.capturePolicy,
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
  dnsBypassRules: null,
  udpBypass: [443, 8443],
  udpRejectOutsideDnsBypass: null,
  udpBypassDestinations: null,
  logLevel: 'warning',
  unifiedDelay: true,
  externalUi: 'ui',
  externalUiUrl: 'https://github.com/Zephyruso/zashboard/releases/latest/download/dist-no-fonts.zip',
  externalController: null,
  hosts: null,
  proxies: null,
  proxyGroups: null,
  ruleProviders: null,
  rules: null,

  capturePolicy: CapturePolicy {
    firewall4Managed: true,
    sourceInterfaces: vars.lanInterfaces,
    sources: [],
    dns6Sources: ['fd00::/8', 'fe80::/10'],
    ports: [22, 80, 443, 8080, 8443],
    udpBypass: vars.udpBypass,
    udpRejectOutsideDnsBypass: vars.udpRejectOutsideDnsBypass,
    udpBypassDestinations: vars.udpBypassDestinations,
    dnsPort: 1053,
    dnsBypassDomainSet: vars.dnsBypassDomainSet,
    dnsBypassRules: vars.dnsBypassRules,
    fakeIp: if vars.dnsBypassDomainSet == null then '28.0.0.0/8' else null,
    bypassMark: 7894,
    bypassGids: [7890],
    dnsBypassGids: [453, 7890],
  },

  tun: Tun {
    enable: true,
    device: 'mihomo0',
    stack: 'system',
    mtu: vars.mtu,
    autoRoute: true,
    autoRedirect: true,
    autoDetectInterface: false,
    iproute2TableIndex: 100,
    iproute2RuleIndex: 5206,
    autoRedirectInputMark: 7892,
    autoRedirectOutputMark: 7894,
    includeInterface: vars.lanInterfaces,
    inet6Address: [],
    dnsHijack: [],
    routeExcludeAddressSet: ['cn-ip'],
    routeExcludeAddress: [
      '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8',
      '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16', '224.0.0.0/3',
    ],
    capturePolicy: vars.capturePolicy,
  },

  dns: DNS {
    enable: true,
    listen: '0.0.0.0:1053',
    ipv6: false,
    directNameserver: ['127.0.0.1:53'],
    enhancedMode: if vars.dnsBypassDomainSet == null then 'fake-ip' else 'redir-host',
    fakeIpRange: if vars.dnsBypassDomainSet == null then '28.0.0.1/8' else null,
  },

  sniffer: Sniffer {
    enable: vars.dnsBypassDomainSet != null,
    sniffDnsCollision: if vars.dnsBypassDomainSet != null then true else null,
    forceDnsMapping: if vars.dnsBypassDomainSet != null then false else null,
    parsePureIp: if vars.dnsBypassDomainSet != null then false else null,
    sniff: if vars.dnsBypassDomainSet != null then {
      TLS: SniffProtocol { ports: [443], overrideDestination: true },
    } else null,
  },

  mihomo_:: configApi.Config {
    'log-level': vars.logLevel,
    'unified-delay': vars.unifiedDelay,
    'external-ui': vars.externalUi,
    'external-ui-url': vars.externalUiUrl,
    'external-controller': vars.externalController,
    hosts: vars.hosts,
    proxies: vars.proxies,
    'proxy-groups': vars.proxyGroups,
    'rule-providers': vars.ruleProviders,
    rules: vars.rules,
    tun: vars.tun.mihomo_,
    dns: vars.dns.mihomo_,
    sniffer: vars.sniffer.mihomo_,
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

  mode: null,
  logLevel: null,
  externalController: null,
  mixedPort: null,
  allowLan: null,
  unifiedDelay: null,
  externalUi: null,
  externalUiUrl: null,
  dns: null,
  tun: null,
  sniffer: null,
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

  local baseDns =
    if vars.dns == null then {}
    else if std.objectHasAll(vars.dns, 'mihomo_') then vars.dns.mihomo_
    else (DNS + vars.dns).mihomo_,
  local mergedDnsBase = nonNull(baseDns) + (if vars.capture != null then nonNull(captureRaw.dns) else {}),
  local mergedDns = configApi.DNS + mergedDnsBase + (
    if vars.tailnet != null then {
      'fake-ip-filter': std.set(std.get(mergedDnsBase, 'fake-ip-filter', []) + tailnetRaw.dns['fake-ip-filter']),
      'nameserver-policy': std.get(mergedDnsBase, 'nameserver-policy', {}) + tailnetRaw.dns['nameserver-policy'],
    } else {}
  ),

  local baseTun =
    if vars.tun == null then {}
    else if std.objectHasAll(vars.tun, 'mihomo_') then vars.tun.mihomo_
    else (Tun + vars.tun).mihomo_,
  local mergedTun = (if vars.capture != null then nonNull(captureRaw.tun) else {}) + nonNull(baseTun),

  local baseSniffer =
    if vars.sniffer == null then {}
    else if std.objectHasAll(vars.sniffer, 'mihomo_') then vars.sniffer.mihomo_
    else (Sniffer + vars.sniffer).mihomo_,
  local mergedSniffer = nonNull(baseSniffer) + (if vars.capture != null then nonNull(captureRaw.sniffer) else {}),

  local topGeneral = nonNull({
    mode: vars.mode,
    'log-level': vars.logLevel,
    'external-controller': vars.externalController,
    'mixed-port': vars.mixedPort,
    'allow-lan': vars.allowLan,
    'unified-delay': vars.unifiedDelay,
    'external-ui': vars.externalUi,
    'external-ui-url': vars.externalUiUrl,
  }),

  mihomo_:: configApi.Config + topGeneral + captureGeneral {
    tailnet: if vars.tailnet != null then tailnetRaw.tailnet else null,
    dns: if std.length(nonNull(mergedDns)) > 0 then mergedDns else null,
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
  VlessProxy:: VlessProxy,
  Hysteria2Proxy:: Hysteria2Proxy,
  DNS:: DNS,
  Sniffer:: Sniffer,
  UDPBypassDestination:: UDPBypassDestination,
  CapturePolicy:: CapturePolicy,
  Tun:: Tun,
  Tailnet:: Tailnet,
  NativeCapture:: NativeCapture,
  Config:: Config,

  finalize:: finalize,
  manifestYaml:: manifestYaml,
}
