local proxyApi = import 'config/lib/api/proxy.libsonnet';
local mihomo = import 'config/lib/mihomo.libsonnet';

local sub = mihomo.Subscription { name: 'sub', url: 'https://example.com/sub' };
local extra = mihomo.InlineProvider {
  name: 'extra',
  nodes: [proxyApi.VlessProxy { name: 'v1', server: '1.2.3.4', port: 443, uuid: '00000000-0000-0000-0000-000000000001' }],
};

local groupSelect = mihomo.Group { name: 'Select', proxies: [mihomo.DIRECT] };

mihomo.finalize([
  groupSelect,
  mihomo.Fallback { name: 'Fetch', proxies: [groupSelect.name, mihomo.DIRECT], testUrl: 'https://example.com/' },
  mihomo.UrlTestGroup { name: 'Auto', providers: [sub.name], tolerance: 100 },
  mihomo.SmartGroup {
    name: 'AI',
    providers: [sub.name, extra.name],
    lowPriorityProviders: [],
    policyPriority: '^🆘 :0.001',
    filter: 'v1',
  },
])
