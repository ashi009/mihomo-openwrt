local mihomo = import 'lib/mihomo.libsonnet';

local sub = mihomo.Subscription { name: 'sub', url: 'https://example.com/sub' };
local extra = mihomo.InlineProvider {
  name: 'extra',
  nodes: [mihomo.VlessProxy { name: 'v1', server: '1.2.3.4', port: 443, uuid: '00000000-0000-0000-0000-000000000001' }],
};

mihomo.finalize([
  mihomo.Group { name: 'Select', proxies: ['DIRECT'] },
  mihomo.Fallback { name: 'Fetch', proxies: ['Select', 'DIRECT'], testUrl: 'https://example.com/' },
  mihomo.UrlTestGroup { name: 'Auto', providers: [sub], tolerance: 100 },
  mihomo.SmartGroup {
    name: 'AI',
    providers: [sub, extra],
    lowPriorityProviders: [],
    policyPriority: '^🆘 :0.001',
    filter: 'v1',
  },
])
