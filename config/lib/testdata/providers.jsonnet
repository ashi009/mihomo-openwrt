local proxyApi = import 'config/lib/api/proxy.libsonnet';
local mihomo = import 'config/lib/mihomo.libsonnet';

local fallback = mihomo.FallbackGroup { name: 'Fetch', proxies: [mihomo.DIRECT] };

mihomo.finalize({
  proxies: {
    sub: mihomo.Subscription { name: 'sub', url: 'https://example.com/sub', proxy: fallback },
    subCustom: mihomo.Subscription {
      name: 'subCustom',
      url: 'https://example.com/sub2',
      interval: 3600,
      excludeFilter: null,
      nameRewrites: [],
    },
    inline: mihomo.InlineProvider {
      name: 'inline',
      prefix: '🆘 ',
      nodes: [
        proxyApi.Hysteria2Proxy { name: 'hy1', server: '1.2.3.4', port: 443, password: 'pw' },
      ],
    },
  },
  rules: {
    classical: mihomo.RuleSet { url: 'https://example.com/rules.list' },
    domain: mihomo.DomainSet { url: 'https://example.com/cn.mrs' },
    ip: mihomo.IpSet { url: 'https://example.com/cn-ip.mrs' },
    inline: mihomo.InlineRuleSet { payload: ['DOMAIN-SUFFIX,ts.net'] },
  },
})
