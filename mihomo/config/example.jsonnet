// Example entrypoint built on //mihomo/config/template:profile.
// Replace the placeholder subscription URL and fallback node below with your own.
// Render with: bazel build //mihomo/config:example

local proxyApi = import 'mihomo/config/lib/api/proxy.libsonnet';
local mihomo = import 'mihomo/config/lib/mihomo.libsonnet';
local profile = import 'mihomo/config/template/profile.libsonnet';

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

local Private = {
  providers:: [
    mihomo.Subscription {
      name: 'main',
      url: 'https://subscription.example.invalid/clash',
    },
  ],
  emergencyNodes:: emergencyNodes,
  // extraFakeIpBypassDomains:: ['+.corp.example'],
  // extraDirectRules:: ['DOMAIN-SUFFIX,corp.example'],
  // mrsRulesBaseUrl:: 'https://cdn.jsdelivr.net/gh/ashi009/mihomo-openwrt@rules',
};

local FlClash = profile.FlClash + Private;

local Native = profile.Native + Private {
  // Static LAN CIDR avoids probing br-lan when `mihomo -t` runs in CI/dev
  // sandboxes. On an OpenWrt router, drop lanInterfaces/sources/hostname/
  // advertiseRoutes below so profile.Native auto-detects br-lan and hostname.
  lanInterfaces:: [],
  captureConfig+:: {
    sources: ['192.168.1.0/24'],
    directUdpDestinations: [{ prefix: '198.51.100.0/24', port: 3478 }],
  },
  tailnetConfig+:: {
    hostname: 'openwrt-router',
    advertiseRoutes: ['192.168.1.0/24'],
    // authKeyFile: 'secrets/tailnet.key',
  },
};

{
  'flclash.yaml': mihomo.manifestYaml(FlClash),
  'native.yaml': mihomo.manifestYaml(Native),
  'native-mrs.yaml': mihomo.manifestYaml(Native + { mrsRulesDir:: 'ruleset' }),
}
