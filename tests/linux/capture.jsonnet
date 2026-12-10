local mihomo = import 'config/lib/mihomo.libsonnet';

local groupGoogleAI = mihomo.Group { name: 'GoogleAI', proxies: [mihomo.DIRECT, mihomo.REJECT, 'verify-host'] };

mihomo.finalize(mihomo.NativeCapture {
  externalController: '0.0.0.0:19090',
  logLevel: 'debug',
  udpRejectOutsideDnsBypass: [8080],
  udpBypassDestinations: [
    mihomo.UDPBypassDestination { prefix: '198.51.100.4/32', port: 8080 },
  ],
  dns+: {
    useHosts: true,
    nameserver: ['127.0.0.1:15353'],
    directNameserver: ['127.0.0.1:15353'],
    defaultNameserver: ['127.0.0.1:15353'],
  },
  hosts: {
    'probe.test': '192.0.2.42',
    'ai.test': '198.51.100.5',
    'download.test': '198.51.100.6',
    'cn-ip.test': '198.51.100.3',
  },
  proxies: [{ name: 'verify-host', type: 'http', server: '127.0.0.1', port: 19081 }],
  proxyGroups: [groupGoogleAI],
  ruleProviders: {
    'cn-ip': { type: 'file', behavior: 'ipcidr', format: 'yaml', path: './cn-ip.yaml' },
    'cn-domain': mihomo.InlineRuleSet { behavior: 'domain', payload: ['download.test'] },
  },
  rules: ['DOMAIN,ai.test,' + groupGoogleAI.name, 'DOMAIN,vertex.test,' + groupGoogleAI.name, 'MATCH,' + mihomo.REJECT],
})
