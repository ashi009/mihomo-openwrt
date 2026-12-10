local mihomo = import 'lib/mihomo.libsonnet';

local sub = mihomo.Subscription { name: 'sub', url: 'https://example.com/sub' };
local auto = mihomo.SmartGroup { name: 'Auto', providers: [sub], policyPriority: '^🆘 :0.001' };
local direct = mihomo.Group { name: 'Direct', proxies: ['DIRECT', auto] };

mihomo.finalize(mihomo.Config {
  general: { mode: 'rule', 'external-controller': ':9090' },
  dns: {
    'fake-ip-filter': ['*', '+.lan'],
    nameserver: ['https://1.1.1.1/dns-query'],
    'nameserver-policy': { 'rule-set:cn-domain': ['223.5.5.5'] },
  },
  sniffer: {
    'skip-domain': ['Mijia Cloud'],
  },
  capture: mihomo.NativeCapture {
    externalUi: null,
    externalUiUrl: null,
    mtu: 1420,
    capturePolicy: { 'udp-bypass': [] },
  },
  tailnet: mihomo.Tailnet { advertiseInterfaces: ['br-lan'] },
  providers: { [sub.name]: sub },
  groups: [auto, direct],
  ruleSets: {
    'cn-domain': mihomo.DomainSet { url: 'https://example.com/cn.mrs' },
    'cn-ip': mihomo.IpSet { url: 'https://example.com/cn-ip.mrs' },
  },
  routing: [
    { set: 'cn-domain', to: direct },
    { set: 'cn-ip', to: direct },
    { match: auto },
  ],
})
