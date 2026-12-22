// Example entrypoint built on //mihomo/config/template:runtime.
// Replace the placeholder subscription URL, fallback node, and routing policy with your own.
// Render with: bazel build //mihomo/config:example

local proxyApi = import 'mihomo/config/lib/api/proxy.libsonnet';
local mihomo = import 'mihomo/config/lib/mihomo.libsonnet';
local sources = import 'mihomo/config/rules/sources.libsonnet';
local runtime = import 'mihomo/config/template/runtime.libsonnet';

local emergencyNodes = [
  proxyApi.Hysteria2Proxy {
    name: 'emergency-node',
    server: 'emergency.example.invalid',
    port: 443,
    password: 'REPLACE_WITH_PASSWORD',
    sni: 'emergency.example.invalid',
    'skip-cert-verify': false,
  },
];

local auto = mihomo.AutoGroup {
  name: 'Auto',
  providers: ['main'],
};

local proxy = mihomo.Group {
  name: 'Proxy',
  proxies: [auto, mihomo.DIRECT],
  providers: ['emergency'],
};

local examplePolicy = mihomo.Policy {
  routing: [
    { domains: ['+.ts.net'], to: mihomo.DIRECT },
    { set: sources.metaCubeX.privateDomain, to: mihomo.DIRECT },
    { set: sources.metaCubeX.cnDomain, to: mihomo.DIRECT },
    { set: sources.metaCubeX.privateIp, to: mihomo.DIRECT, noResolve: true },
    { set: sources.metaCubeX.cnIp, to: mihomo.DIRECT },
  ],
  otherwise: proxy,
  domesticRuleSets: [sources.metaCubeX.cnDomain],
};

local Site = {
  policy: examplePolicy,
  subscriptions: {
    main: mihomo.Subscription {
      url: 'https://subscription.example.invalid/clash',
    },
    emergency: mihomo.InlineProvider {
      nodes: emergencyNodes,
    },
  },
};

{
  'flclash.yaml': mihomo.manifestYaml(runtime.FlClash + Site),
  'native.yaml': mihomo.manifestYaml(runtime.Native + Site {
    // Static LAN CIDR avoids probing br-lan when `mihomo -t` runs in CI/dev
    // sandboxes. On an OpenWrt router, drop lanInterfaces/sources/hostname/
    // advertiseRoutes below so runtime.Native auto-detects br-lan and hostname.
    lanInterfaces:: [],
    capture+: {
      sources: ['192.168.1.0/24'],
      directUdpDestinations: [{ prefix: '198.51.100.0/24', port: 3478 }],
    },
    tailnet+: {
      hostname: 'openwrt-router',
      advertiseRoutes: ['192.168.1.0/24'],
      // authKeyFile: 'secrets/tailnet.key',
    },
  }),
}
