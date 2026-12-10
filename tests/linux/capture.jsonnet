local mihomo = import 'lib/mihomo.libsonnet';

mihomo.finalize(mihomo.NativeCapture {
  capturePolicy: {
    'udp-reject-outside-dns-bypass': [8080],
    'udp-bypass-destinations': [mihomo.UDPBypassDestination { prefix: '198.51.100.4/32', port: 8080 }],
  },
  dns: {
    'use-hosts': true,
    nameserver: ['127.0.0.1:15353'],
    'direct-nameserver': ['127.0.0.1:15353'],
    'default-nameserver': ['127.0.0.1:15353'],
  },
  extra: {
    'external-controller': '0.0.0.0:19090',
    'log-level': 'debug',
    hosts: {
      'probe.test': '192.0.2.42',
      'ai.test': '198.51.100.5',
      'download.test': '198.51.100.6',
      'cn-ip.test': '198.51.100.3',
    },
    proxies: [{ name: 'verify-host', type: 'http', server: '127.0.0.1', port: 19081 }],
    'proxy-groups': [{ name: 'GoogleAI', type: 'select', proxies: ['DIRECT', 'REJECT', 'verify-host'] }],
    'rule-providers': {
      'cn-ip': { type: 'file', behavior: 'ipcidr', format: 'yaml', path: './cn-ip.yaml' },
      'cn-domain': { type: 'inline', behavior: 'domain', payload: ['download.test'] },
    },
    rules: ['DOMAIN,ai.test,GoogleAI', 'DOMAIN,vertex.test,GoogleAI', 'MATCH,REJECT'],
  },
})
