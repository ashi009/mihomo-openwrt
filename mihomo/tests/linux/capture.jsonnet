local configApi = import 'mihomo/config/lib/api/config.libsonnet';
local proxyApi = import 'mihomo/config/lib/api/proxy.libsonnet';
local ruleApi = import 'mihomo/config/lib/api/rule.libsonnet';
local mihomo = import 'mihomo/config/lib/mihomo.libsonnet';

local verifyHost = { name: 'verify-host', type: 'http', server: '127.0.0.1', port: 19081 };
local groupGoogleAI = proxyApi.ProxyGroup { name: 'GoogleAI', type: 'select', proxies: [mihomo.DIRECT, mihomo.REJECT, verifyHost.name] };

mihomo.finalize(configApi.Config {
  'external-controller': '0.0.0.0:19090',
  'log-level': 'debug',
  'unified-delay': true,
  'external-ui': 'ui',
  'external-ui-url': 'https://github.com/Zephyruso/zashboard/releases/latest/download/dist-no-fonts.zip',
  tun: configApi.Tun {
    enable: true,
    device: 'mihomo0',
    stack: 'system',
    mtu: 1500,
    'auto-route': true,
    'auto-redirect': true,
    'auto-detect-interface': false,
    'iproute2-table-index': 100,
    'iproute2-rule-index': 5206,
    'auto-redirect-input-mark': 7892,
    'auto-redirect-output-mark': 7894,
    'include-interface': ['br-lan'],
    'inet6-address': [],
    'dns-hijack': [],
    'route-exclude-address-set': ['cn-ip'],
    'route-exclude-address': [
      '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8',
      '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16', '224.0.0.0/3',
    ],
    'capture-policy': configApi.CapturePolicy {
      'firewall4-managed': true,
      'source-interfaces': ['br-lan'],
      sources: [],
      'dns6-sources': ['fd00::/8', 'fe80::/10'],
      ports: [22, 80, 443, 8080, 8443],
      'udp-bypass': [443, 8443],
      'udp-reject-outside-dns-bypass': [8080],
      'udp-bypass-destinations': [
        configApi.UDPBypassDestination { prefix: '198.51.100.4/32', port: 8080 },
      ],
      'dns-port': 1053,
      'dns-bypass-domain-set': 'cn-domain',
      'bypass-mark': 7894,
      'bypass-gids': [7890],
      'dns-bypass-gids': [453, 7890],
      'bypass-dscp': [4],
    },
  },
  dns: configApi.DNS {
    enable: true,
    listen: '0.0.0.0:1053',
    ipv6: false,
    'enhanced-mode': 'redir-host',
    'use-hosts': true,
    nameserver: ['127.0.0.1:15353'],
    'direct-nameserver': ['127.0.0.1:15353'],
    'default-nameserver': ['127.0.0.1:15353'],
  },
  sniffer: configApi.Sniffer {
    enable: true,
    'sniff-dns-collision': true,
    'force-dns-mapping': false,
    'parse-pure-ip': false,
    sniff: {
      TLS: configApi.SniffProtocol { ports: [443], 'override-destination': true },
    },
  },
  hosts: {
    'probe.test': '192.0.2.42',
    'ai.test': '198.51.100.5',
    'download.test': '198.51.100.6',
    'cn-ip.test': '198.51.100.3',
  },
  proxies: [verifyHost],
  'proxy-groups': [groupGoogleAI],
  'rule-providers': {
    'cn-ip': { type: 'file', behavior: 'ipcidr', format: 'yaml', path: './cn-ip.yaml' },
    'cn-domain': ruleApi.RuleProvider { type: 'inline', behavior: 'domain', payload: ['download.test'] },
  },
  rules: ['DOMAIN,ai.test,' + groupGoogleAI.name, 'DOMAIN,vertex.test,' + groupGoogleAI.name, 'MATCH,' + mihomo.REJECT],
})
