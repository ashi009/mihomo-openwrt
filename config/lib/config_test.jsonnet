local proxyApi = import 'config/lib/api/proxy.libsonnet';
local mihomo = import 'config/lib/mihomo.libsonnet';

local mainProvider = mihomo.InlineProvider {
  name: 'main',
  nodes: [
    proxyApi.VlessProxy {
      name: 'v1',
      server: '198.51.100.1',
      port: 443,
      uuid: '00000000-0000-0000-0000-000000000001',
      network: 'tcp',
      tls: true,
      servername: 'example.com',
      flow: 'xtls-rprx-vision',
      'client-fingerprint': 'chrome',
      udp: true,
      'packet-encoding': 'xudp',
    },
  ],
};

local emergencyProvider = mihomo.InlineProvider {
  name: 'emergency',
  prefix: '🆘 ',
  nodes: [
    proxyApi.Hysteria2Proxy {
      name: 'hy1',
      server: '198.51.100.2',
      port: 443,
      password: 'pw',
      sni: 'example.com',
    },
  ],
};

local emergency = mihomo.Group { name: 'Emergency', providers: [emergencyProvider] };
local fallback = mihomo.FallbackGroup { name: 'Fetch', proxies: [emergency, mihomo.DIRECT] };
local auto = mihomo.UrlTestGroup { name: 'Auto', providers: [mainProvider], tolerance: 100 };
local smart = mihomo.SmartGroup {
  name: 'Smart',
  providers: [mainProvider],
  lowPriorityProviders: [emergencyProvider],
  policyPriority: '^🆘 :0.001',
};
local select = mihomo.Group { name: 'Select', proxies: [smart, auto, fallback, mihomo.DIRECT] };
local direct = mihomo.Group { name: 'Direct', proxies: [mihomo.DIRECT, select] };

local base = mihomo.Config {
  fakeIpBypassDomains: ['*', '+.lan'],
  skipSniffDomains: ['Mijia Cloud'],
  providers: [mainProvider, emergencyProvider],
  groups: [select, smart, auto, fallback, emergency, direct],
  ruleSets: {
    directRules: mihomo.InlineRuleSet { payload: ['DOMAIN-SUFFIX,ts.net'] },
    'cn-domain': mihomo.InlineRuleSet { behavior: 'domain', payload: ['example.cn'] },
    'cn-ip': mihomo.InlineRuleSet { behavior: 'ipcidr', payload: ['198.51.100.0/24'] },
  },
  routing: [
    { set: 'directRules', to: direct },
    { set: 'cn-domain', to: direct },
    { set: 'cn-ip', to: direct },
    { match: select },
  ],
};

{
  'client.json': mihomo.finalize(base {
    localProxyPort: 7890,
    excludeTunCidrs: ['100.64.0.0/10'],
  }),
  'native.json': mihomo.finalize(base {
    remoteNameservers: ['https://1.1.1.1/dns-query#' + auto.name],
    lanNameservers: ['127.0.0.1:53'],
    capture: mihomo.NativeCapture {
      lanInterfaces: [],
      sources: ['192.168.1.0/24'],
      dashboard: false,
      mtu: 1420,
      rejectForeignUdpPorts: [443, 8443],
      directUdpDestinations: [
        { prefix: '167.254.176.0/21', port: 3478 },
        { prefix: '3.23.233.57/32' },
      ],
      sniffPureIp: true,
      sniffTlsPorts: [443, 8443],
    },
    tailnet: mihomo.Tailnet {
      hostname: 'test-router',
      advertiseRoutes: ['192.168.1.0/24'],
    },
  }),
}
