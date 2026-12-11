local mihomo = import 'config/lib/mihomo.libsonnet';

local verifyHost = { name: 'verify-host', type: 'http', server: '127.0.0.1', port: 19081 };
local groupGoogleAI = mihomo.Group { name: 'GoogleAI', proxies: [mihomo.DIRECT, mihomo.REJECT, verifyHost] };
mihomo.finalize(mihomo.Overlay {
  capture: mihomo.NativeCapture {
    logLevel: 'debug',
    directUdpDestinations: [{ prefix: '198.51.100.4/32', port: 8080 }],
  },
  override: {
    'external-controller': '0.0.0.0:19090',
    tun+: {
      'capture-policy'+: {
        'dns-bypass-domain-set': 'cn-domain',
        'dns-bypass-rules': null,
        'udp-reject-outside-dns-bypass': [8080],
      },
    },
    dns+: {
      'use-hosts': true,
      nameserver: ['127.0.0.1:15353'],
      'direct-nameserver': ['127.0.0.1:15353'],
      'default-nameserver': ['127.0.0.1:15353'],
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
      'cn-domain': mihomo.InlineRuleSet { behavior: 'domain', payload: ['download.test'] },
    },
    rules: ['DOMAIN,ai.test,' + groupGoogleAI.name, 'DOMAIN,vertex.test,' + groupGoogleAI.name, 'MATCH,' + mihomo.REJECT],
  },
})
