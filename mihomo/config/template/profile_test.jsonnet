local proxyApi = import 'mihomo/config/lib/api/proxy.libsonnet';
local mihomo = import 'mihomo/config/lib/mihomo.libsonnet';
local profile = import 'mihomo/config/template/profile.libsonnet';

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

local subProvider = mihomo.Subscription {
  name: 'sub',
  url: 'https://subscription.example.invalid/clash',
};

local emergencyNodes = [
  proxyApi.Hysteria2Proxy {
    name: 'hy1',
    server: '198.51.100.2',
    port: 443,
    password: 'pw',
    sni: 'example.com',
  },
];

{
  'client.json': mihomo.finalize(profile.FlClash {
    providers:: [mainProvider],
  }),
  'native.json': mihomo.finalize(profile.Native {
    providers:: [subProvider],
    emergencyNodes:: emergencyNodes,
    extraFakeIpBypassDomains:: ['+.corp.example'],
    extraDirectRules:: ['DOMAIN-SUFFIX,corp.example'],
    captureConfig+:: {
      lanInterfaces: [],
      sources: ['192.168.1.0/24'],
      directUdpDestinations: [
        { prefix: '198.51.100.0/24', port: 3478 },
        { prefix: '203.0.113.10/32' },
      ],
    },
    tailnetConfig: mihomo.Tailnet {
      hostname: 'test-router',
      advertiseRoutes: ['192.168.1.0/24'],
    },
  }),
}
