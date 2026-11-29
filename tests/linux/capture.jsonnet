local capture = import 'capture.libsonnet';
capture() + {
  'external-controller': '0.0.0.0:19090',
  'mixed-port': 7890,
  'allow-lan': true,
  'log-level': 'debug',
  hosts: {
    'probe.test': '192.0.2.42',
    'ai.test': '198.51.100.5',
    'download.test': '198.51.100.6',
    'cn-ip.test': '198.51.100.3',
  },
  'proxy-groups': [{ name: 'GoogleAI', type: 'select', proxies: ['DIRECT', 'REJECT'] }],
  'rule-providers': {
    'cn-ip': { type: 'file', behavior: 'ipcidr', format: 'yaml', path: './cn-ip.yaml' },
    'cn-domain': { type: 'inline', behavior: 'domain', payload: ['download.test'] },
  },
  dns+: {
    'use-hosts': true,
    nameserver: ['127.0.0.1:15353'],
    'direct-nameserver': ['127.0.0.1:15353'],
    'default-nameserver': ['127.0.0.1:15353'],
  },
  rules: ['DOMAIN,ai.test,GoogleAI', 'DOMAIN,vertex.test,GoogleAI', 'MATCH,REJECT'],
}
