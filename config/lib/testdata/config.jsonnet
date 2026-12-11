local mihomo = import 'config/lib/mihomo.libsonnet';

local sub = mihomo.Subscription { name: 'sub', url: 'https://example.com/sub' };
local auto = mihomo.SmartGroup { name: 'Auto', providers: [sub.name], policyPriority: '^🆘 :0.001' };
local direct = mihomo.Group { name: 'Direct', proxies: [mihomo.DIRECT, auto.name] };

mihomo.finalize(mihomo.Config {
  remoteNameservers: ['https://1.1.1.1/dns-query'],
  lanNameservers: ['127.0.0.1:53'],
  fakeIpBypassDomains: ['*', '+.lan'],
  skipSniffDomains: ['Mijia Cloud'],
  capture: mihomo.NativeCapture {
    dashboard: false,
    mtu: 1420,
    rejectForeignUdpPorts: [443, 8443],
  },
  tailnet: mihomo.Tailnet { advertiseInterfaces: ['br-lan'] },
  providers: { [sub.name]: sub },
  groups: [auto, direct],
  ruleSets: {
    'cn-domain': mihomo.DomainSet { url: 'https://example.com/cn.mrs' },
    'cn-ip': mihomo.IpSet { url: 'https://example.com/cn-ip.mrs' },
  },
  routing: [
    { set: 'cn-domain', to: direct.name },
    { set: 'cn-ip', to: direct.name },
    { match: auto.name },
  ],
})
