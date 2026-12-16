// Opinionated non-secret routing/profile skeletons built on mihomo.libsonnet.
// Consumers supply private providers/nodes and any site-specific overrides.

local mihomo = import 'mihomo/config/lib/mihomo.libsonnet';

local acl4ssr = 'https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/';
local quixotic = 'https://raw.githubusercontent.com/QuixoticHeart/rule-set/refs/heads/ruleset/meta/';

local Profile = {
  local vars = self,

  // Required consumer inputs
  providers:: error "'providers' is required",
  emergencyNodes:: [],

  // Variant & site extension knobs
  useSmart:: false,
  emergencyEnabled:: true,
  subscriptionTestUrl:: null,
  apiTlsAddress:: null,
  localProxyPort:: null,
  remoteNameservers:: null,
  lanNameservers:: null,
  excludeTunCidrs:: null,
  captureConfig:: null,
  tailnetConfig:: null,
  aiExtraProviders:: [],
  aiUnlockFilter:: '(?i)美国ai解锁',
  emergencyFilter:: '(?i)🆘|应急|emergency',
  extraFakeIpBypassDomains:: [],
  extraDirectRules:: [],
  mrsRulesDir:: null,
  mrsRulesBaseUrl:: null,
  extraDirectDomains:: [],

  local latencyGroup =
    if vars.useSmart then mihomo.SmartGroup
    else mihomo.UrlTestGroup,

  local emergencyPrefix = '🆘 ',
  local hasEmergencyProvider = vars.emergencyEnabled && std.length(vars.emergencyNodes) > 0,
  local emergencyProvider = mihomo.InlineProvider {
    name: 'emergency',
    nodes: vars.emergencyNodes,
    prefix: emergencyPrefix,
  },
  local emergencyProviders = if hasEmergencyProvider then [emergencyProvider] else [],

  local httpUrls = [p.url for p in vars.providers if std.objectHas(p, 'url')],
  local defaultSubTestUrl =
    if std.length(httpUrls) > 0 then std.join('/', std.split(httpUrls[0], '/')[0:3]) + '/'
    else null,
  local resolvedSubTestUrl =
    if vars.subscriptionTestUrl != null then vars.subscriptionTestUrl
    else defaultSubTestUrl,

  local subscriptionDownload = mihomo.FallbackGroup {
    name: '📥 订阅更新',
    proxies: [emergency, mihomo.DIRECT],
    // Probe the subscription host: gstatic may be blocked on DIRECT.
    [if resolvedSubTestUrl != null then 'testUrl']: resolvedSubTestUrl,
  },

  local regularProviders = [
    if std.objectHas(p, 'url') && p.proxy == null then
      p { proxy: if hasEmergencyProvider then subscriptionDownload else mihomo.DIRECT }
    else p
    for p in vars.providers
  ],

  local emergency = mihomo.Group {
    name: '🆘 应急节点',
    providers: emergencyProviders + regularProviders,
    excludeType: 'direct',
    filter: vars.emergencyFilter,
  },
  local emergencyGroups = if vars.emergencyEnabled then [emergency] else [],

  local latency = latencyGroup {
    providers: regularProviders,
  },

  // ── region groups ─────────────────────────────────────────────────────────
  local hk = latency { name: '🇭🇰 香港节点', filter: '(?i)香港|HK|Hong Kong|HongKong' },
  local tw = latency { name: '🇨🇳 台湾节点', filter: '(?i)台湾|TW|Taiwan' },
  local sg = latency { name: '🇸🇬 狮城节点', filter: '(?i)新加坡|SG|Singapore' },
  local jp = latency { name: '🇯🇵 日本节点', filter: '(?i)日本|JP|Japan' },
  local us = latency { name: '🇺🇲 美国节点', tolerance: 150, filter: '(?i)美国|US|United States|洛杉矶|硅谷|西雅图|圣何塞|纽约|堪萨斯' },
  local kr = latency { name: '🇰🇷 韩国节点', filter: '(?i)韩国|KR|Korea' },
  local regions = [hk, tw, sg, jp, us, kr],

  local auto = latency { name: '♻️ 自动选择' },
  local manual = mihomo.Group { name: '🚀 手动切换', providers: regularProviders, excludeType: 'direct' },
  local netflixNode = mihomo.Group { name: '🎥 奈飞节点', providers: regularProviders, excludeType: 'direct', filter: '(?i)Netflix|奈飞|NF|流媒体' },
  local select = mihomo.Group {
    name: '🚀 节点选择',
    proxies: [auto] + regions + [manual, mihomo.DIRECT] + emergencyGroups,
  },

  local appMenu = [select, auto] + regions + [manual, mihomo.DIRECT],
  local msMenu = [mihomo.DIRECT, select, us, hk, tw, sg, jp, kr, manual],
  local app(name, head=[]) = mihomo.Group { name: name, proxies: head + appMenu },
  local ms(name) = mihomo.Group { name: name, proxies: msMenu },
  local aiUnlock = latency {
    name: '🇺🇸 AI解锁节点',
    providers+: vars.aiExtraProviders,
    filter: vars.aiUnlockFilter,
  },
  local aiMenu = [jp, us, sg, tw, kr, aiUnlock],
  local googleAIMenu = [aiUnlock, us, jp, sg, tw, kr],

  local mrsMode = vars.mrsRulesDir != null || vars.mrsRulesBaseUrl != null,
  local hasExtraDirectDomains = std.length(vars.extraDirectDomains) > 0,

  local mrsDomain(file) =
    if vars.mrsRulesDir != null then mihomo.FileDomainSet { path: vars.mrsRulesDir + '/' + file }
    else mihomo.DomainSet { url: vars.mrsRulesBaseUrl + '/' + file, path: 'ruleset/' + file },
  local mrsIp(file) =
    if vars.mrsRulesDir != null then mihomo.FileIpSet { path: vars.mrsRulesDir + '/' + file }
    else mihomo.IpSet { url: vars.mrsRulesBaseUrl + '/' + file, path: 'ruleset/' + file },

  // ── service / routing target groups ───────────────────────────────────────
  local globalDirect = mihomo.Group { name: '🎯 全球直连', proxies: [mihomo.DIRECT, select, auto] },
  local tailscale = mihomo.Group { name: '🔗 Tailscale', proxies: [mihomo.DIRECT, hk, jp, sg, select] },
  local telegram = app('📲 电报消息'),
  local ai = mihomo.Group { name: if mrsMode then '💬 AI' else '💬 Ai平台', proxies: aiMenu },
  local googleAI = mihomo.Group { name: '💬 Google AI', proxies: googleAIMenu },
  local youtube = app('📹 油管视频'),
  local netflix = app('🎥 奈飞视频', head=[netflixNode]),
  local bahamut = mihomo.Group { name: '📺 巴哈姆特', proxies: [tw, select, manual, mihomo.DIRECT] },
  local bilibili = mihomo.Group { name: '📺 哔哩哔哩', proxies: [globalDirect, tw, hk] },
  local proxyMedia = app('🌍 国外媒体'),
  local chinaMedia = mihomo.Group { name: '🌏 国内媒体', proxies: [mihomo.DIRECT, hk, tw, sg, jp, manual] },
  local fcm = ms('📢 谷歌FCM'),
  local bing = ms('Ⓜ️ 微软Bing'),
  local oneDrive = ms('Ⓜ️ 微软云盘'),
  local microsoft = ms('Ⓜ️ 微软服务'),
  local apple = ms('🍎 苹果服务'),
  local game = ms('🎮 游戏平台'),
  local netease = mihomo.Group { name: '🎶 网易音乐', proxies: [mihomo.DIRECT, select, auto] },
  local adblock = mihomo.Group { name: '🛑 广告拦截', proxies: [mihomo.REJECT, mihomo.DIRECT] },
  local appPurify = mihomo.Group { name: '🍃 应用净化', proxies: [mihomo.REJECT, mihomo.DIRECT] },
  local fish = mihomo.Group { name: '🐟 漏网之鱼', proxies: [select, auto, mihomo.DIRECT] + regions + [manual] },

  local mrsGroups = [
    select,
  ] + emergencyGroups + (if hasEmergencyProvider then [subscriptionDownload] else []) + [
    manual,
    auto,
    googleAI,
    ai,
    aiUnlock,
    netflix,
    bahamut,
    bilibili,
    tailscale,
    adblock,
    globalDirect,
  ] + regions + [netflixNode],

  local legacyGroups = [
    select,
  ] + emergencyGroups + (if hasEmergencyProvider then [subscriptionDownload] else []) + [
    manual,
    auto,
    telegram,
    ai,
    googleAI,
    aiUnlock,
    youtube,
    netflix,
    bahamut,
    bilibili,
    proxyMedia,
    chinaMedia,
    fcm,
    bing,
    oneDrive,
    microsoft,
    apple,
    game,
    netease,
    globalDirect,
    tailscale,
    adblock,
    appPurify,
    fish,
  ] + regions + [netflixNode],

  local mrsRuleSets = (if hasExtraDirectDomains then {
    Direct: mihomo.InlineDomainSet { payload: vars.extraDirectDomains },
  } else {}) + {
    Tailscale: mihomo.InlineDomainSet { payload: [
      'controlplane.tailscale.com',
      'log.tailscale.com',
      '+.tailscale.io',
    ] },
    GoogleAI: mrsDomain('google-ai.mrs'),
    AI: mrsDomain('ai.mrs'),
    Netflix: mrsDomain('netflix.mrs'),
    Bahamut: mrsDomain('bahamut.mrs'),
    Bilibili: mrsDomain('bilibili.mrs'),
    Reject: mrsDomain('reject.mrs'),
    DirectDomain: mrsDomain('direct-domain.mrs'),
    PrivateIP: mrsIp('private-ip.mrs'),
    NetflixIP: mrsIp('netflix-ip.mrs'),
    CNIP: mrsIp('cn-ip.mrs'),
  },

  local legacyRuleSets = {
      // Hand-maintained direct-access overrides (sites upstream rule-sets miss).
      Direct: mihomo.InlineRuleSet { payload: [
        'DOMAIN-SUFFIX,ts.net',
      ] + vars.extraDirectRules },
      // Keep client control/relay direct without catching tailscale.com or login.tailscale.com.
      Tailscale: mihomo.InlineRuleSet { payload: [
        'DOMAIN,controlplane.tailscale.com',
        'DOMAIN-WILDCARD,derp*.tailscale.com',
        'DOMAIN,log.tailscale.com',
        'DOMAIN-SUFFIX,tailscale.io',
      ] },
      GoogleAI: mihomo.InlineRuleSet { payload: [
        'DOMAIN-SUFFIX,googleapis.com',
        // Chrome can reuse one HTTP/2 connection across clients6 hosts.
        'DOMAIN-SUFFIX,clients6.google.com',
        'DOMAIN,stitch.withgoogle.com',
        // All Vertex AI hosts, including regional *-aiplatform endpoints.
        'DOMAIN-SUFFIX,antigravity-unleash.goog',
        'DOMAIN-SUFFIX,antigravity.google',
        'DOMAIN-SUFFIX,aistudio.google.com',
        'DOMAIN-SUFFIX,gemini.google.com',
        'DOMAIN-SUFFIX,gemini.gstatic.com',
        // Gemini app APIs must precede the generic Japan-first AI rules.
        'DOMAIN,appsgenaiserver-pa.clients.google.com',
        'DOMAIN,geminiweb-pa.clients.google.com',
        'DOMAIN-SUFFIX,makersuite.google.com',
        'DOMAIN-SUFFIX,notebooklm.google.com',
      ] },
      LocalAreaNetwork: mihomo.RuleSet { url: acl4ssr + 'LocalAreaNetwork.list' },
      UnBan: mihomo.RuleSet { url: acl4ssr + 'UnBan.list' },
      BanAD: mihomo.RuleSet { url: acl4ssr + 'BanAD.list' },
      BanProgramAD: mihomo.RuleSet { url: acl4ssr + 'BanProgramAD.list' },
      GoogleFCM: mihomo.RuleSet { url: acl4ssr + 'Ruleset/GoogleFCM.list' },
      GoogleCN: mihomo.RuleSet { url: acl4ssr + 'GoogleCN.list' },
      SteamCN: mihomo.RuleSet { url: acl4ssr + 'Ruleset/SteamCN.list' },
      Bing: mihomo.RuleSet { url: acl4ssr + 'Bing.list' },
      OneDrive: mihomo.RuleSet { url: acl4ssr + 'OneDrive.list' },
      Microsoft: mihomo.RuleSet { url: acl4ssr + 'Microsoft.list' },
      Apple: mihomo.RuleSet { url: acl4ssr + 'Apple.list' },
      Telegram: mihomo.RuleSet { url: acl4ssr + 'Telegram.list' },
      AI: mihomo.RuleSet { url: quixotic + 'ai.list' },
      NetEaseMusic: mihomo.RuleSet { url: acl4ssr + 'Ruleset/NetEaseMusic.list' },
      Epic: mihomo.RuleSet { url: acl4ssr + 'Ruleset/Epic.list' },
      Origin: mihomo.RuleSet { url: acl4ssr + 'Ruleset/Origin.list' },
      Sony: mihomo.RuleSet { url: acl4ssr + 'Ruleset/Sony.list' },
      Steam: mihomo.RuleSet { url: acl4ssr + 'Ruleset/Steam.list' },
      Nintendo: mihomo.RuleSet { url: acl4ssr + 'Ruleset/Nintendo.list' },
      YouTube: mihomo.RuleSet { url: acl4ssr + 'Ruleset/YouTube.list' },
      Netflix: mihomo.RuleSet { url: acl4ssr + 'Ruleset/Netflix.list' },
      Bahamut: mihomo.RuleSet { url: acl4ssr + 'Ruleset/Bahamut.list' },
      BilibiliHMT: mihomo.RuleSet { url: acl4ssr + 'Ruleset/BilibiliHMT.list' },
      Bilibili: mihomo.RuleSet { url: acl4ssr + 'Ruleset/Bilibili.list' },
      ChinaMedia: mihomo.RuleSet { url: acl4ssr + 'ChinaMedia.list' },
      ProxyMedia: mihomo.RuleSet { url: acl4ssr + 'ProxyMedia.list' },
      ProxyGFWlist: mihomo.RuleSet { url: acl4ssr + 'ProxyGFWlist.list' },
      Download: mihomo.RuleSet { url: acl4ssr + 'Download.list' },
      'cn-domain': mihomo.DomainSet { url: quixotic + 'domain/cn.mrs' },
      'cn-ip': mihomo.IpSet { url: quixotic + 'ipcidr/cn.mrs' },
    },

  local mrsRouting = [
    // Phase 1: pure domain rules (full MatchDomainDirect evaluation)
    { domainSuffix: 'ts.net', to: globalDirect },
  ] + (if hasExtraDirectDomains then [
    { set: 'Direct', to: globalDirect },
  ] else []) + [
    { set: 'Tailscale', to: tailscale },
    { domainWildcard: 'derp*.tailscale.com', to: tailscale },
    { set: 'GoogleAI', to: googleAI },
    { set: 'AI', to: ai },
    { set: 'Netflix', to: netflix },
    { set: 'Bahamut', to: bahamut },
    { set: 'Bilibili', to: bilibili },
    { set: 'Reject', to: adblock },
    { set: 'DirectDomain', to: globalDirect },
    // Phase 2: pure IP-CIDR rules
    { set: 'PrivateIP', to: globalDirect, noResolve: true },
    { set: 'NetflixIP', to: netflix, noResolve: true },
    { set: 'CNIP', to: globalDirect },
    // Phase 3: whitelist proxy fallback
    { match: select },
  ],

  local legacyRouting = [
      { set: 'GoogleAI', to: googleAI },
      { set: 'Direct', to: globalDirect },
      { set: 'Tailscale', to: tailscale },
      { set: 'LocalAreaNetwork', to: globalDirect },
      { set: 'UnBan', to: globalDirect },
      { set: 'BanAD', to: adblock },
      { set: 'BanProgramAD', to: appPurify },
      { set: 'GoogleFCM', to: fcm },
      { set: 'GoogleCN', to: globalDirect },
      { set: 'SteamCN', to: globalDirect },
      { set: 'Bing', to: bing },
      { set: 'OneDrive', to: oneDrive },
      { set: 'Microsoft', to: microsoft },
      { set: 'Apple', to: apple },
      { set: 'Telegram', to: telegram },
      { set: 'AI', to: ai },
      { set: 'NetEaseMusic', to: netease },
      { set: 'Epic', to: game },
      { set: 'Origin', to: game },
      { set: 'Sony', to: game },
      { set: 'Steam', to: game },
      { set: 'Nintendo', to: game },
      { set: 'YouTube', to: youtube },
      { set: 'Netflix', to: netflix },
      { set: 'Bahamut', to: bahamut },
      { set: 'BilibiliHMT', to: bilibili },
      { set: 'Bilibili', to: bilibili },
      { set: 'ChinaMedia', to: chinaMedia },
      { set: 'ProxyMedia', to: proxyMedia },
      { set: 'ProxyGFWlist', to: select },
      { set: 'Download', to: globalDirect },
      { set: 'cn-domain', to: globalDirect },
      { set: 'cn-ip', to: globalDirect },
      { match: fish },
    ],

  mihomo_:: mihomo.Config {
    apiTlsAddress: vars.apiTlsAddress,
    localProxyPort: vars.localProxyPort,
    domesticRuleSets: if mrsMode then ['Bilibili', 'DirectDomain'] else ['cn-domain'],
    remoteNameservers: vars.remoteNameservers,
    lanNameservers: vars.lanNameservers,
    fakeIpBypassDomains: ['*', '+.lan', '+.local', '+.market.xiaomi.com', '+.ts.net'] + vars.extraFakeIpBypassDomains,
    excludeTunCidrs: vars.excludeTunCidrs,
    skipSniffDomains: ['Mijia Cloud', '+.push.apple.com'],
    capture: vars.captureConfig,
    tailnet: vars.tailnetConfig,

    providers: regularProviders + emergencyProviders + vars.aiExtraProviders,
    groups: if mrsMode then mrsGroups else legacyGroups,
    ruleSets: if mrsMode then mrsRuleSets else legacyRuleSets,
    routing: if mrsMode then mrsRouting else legacyRouting,
  },
};

local FlClash = Profile {
  emergencyEnabled:: false,
  localProxyPort:: 7890,
  excludeTunCidrs:: ['100.64.0.0/10', '100.100.100.100/32'],
};

local Native = Profile {
  local vars = self,

  lanInterfaces:: ['br-lan'],
  useSmart:: true,
  apiTlsAddress:: ':9443',
  tailnetConfig:: mihomo.Tailnet { advertiseInterfaces: vars.lanInterfaces },
  captureConfig:: mihomo.NativeCapture {
    lanInterfaces: vars.lanInterfaces,
    routeExcludeSets: if vars.mrsRulesDir != null || vars.mrsRulesBaseUrl != null then [] else ['cn-ip'],
    dashboard: false,
    mtu: 1420,
    rejectForeignUdpPorts: [443, 8443],
    sniffPureIp: true,
    sniffTlsPorts: [443, 8443],
  },
  // Resolve proxy servers and CN domains independently via domestic DoH.
  remoteNameservers:: [
    'https://1.1.1.1/dns-query#🇯🇵 日本节点',
    'https://8.8.8.8/dns-query#🇭🇰 香港节点',
  ],
  lanNameservers:: ['127.0.0.1:53'],
};

{
  Profile:: Profile,
  FlClash:: FlClash,
  Native:: Native,
}
