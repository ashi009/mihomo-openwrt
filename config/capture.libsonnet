// Shared IPv4 proxy scope and DNS exceptions.
function(lanInterfaces=['br-lan'], mtu=1500, dnsBypassDomainSet='cn-domain') {
  // Console goes to logd; dashboard subscribers still receive info/debug events.
  'log-level': 'warning',
  // Match the existing router/FlClash health-check timing semantics.
  'unified-delay': true,
  'external-ui': 'ui',
  'external-ui-url': 'https://github.com/Zephyruso/zashboard/releases/latest/download/dist-no-fonts.zip',
  tun: {
    enable: true,
    device: 'mihomo0',
    stack: 'system',
    mtu: mtu,
    'auto-route': true,
    'auto-redirect': true,
    'auto-detect-interface': false,
    'iproute2-table-index': 100,
    'iproute2-rule-index': 5206,
    'auto-redirect-input-mark': 7892,
    'auto-redirect-output-mark': 7894,
    'include-interface': lanInterfaces,
    'inet6-address': [],
    'dns-hijack': [],
    'route-exclude-address-set': ['cn-ip'],
    'route-exclude-address': [
      '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8',
      '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16', '224.0.0.0/3',
    ],
    'capture-policy': {
      'firewall4-managed': true,
      'source-interfaces': lanInterfaces,
      sources: [],
      'dns6-sources': ['fd00::/8', 'fe80::/10'],
      ports: [22, 80, 443, 8080, 8443],
      'udp-bypass': [443, 8443],
      'dns-port': 1053,
      'bypass-mark': 7894,
      'bypass-gids': [7890],
      'dns-bypass-gids': [453, 7890],
    } + (if dnsBypassDomainSet == null then { 'fake-ip': '28.0.0.0/8' }
         else { 'dns-bypass-domain-set': dnsBypassDomainSet }),
  },
  dns: {
    enable: true,
    listen: '0.0.0.0:1053',
    ipv6: false,
    'direct-nameserver': ['127.0.0.1:53'],
  } + (if dnsBypassDomainSet == null then { 'enhanced-mode': 'fake-ip', 'fake-ip-range': '28.0.0.1/8' }
       else { 'enhanced-mode': 'redir-host' }),
  sniffer: if dnsBypassDomainSet == null then { enable: false } else {
    enable: true,
    'sniff-dns-collision': true,
    'force-dns-mapping': false,
    'parse-pure-ip': false,
    sniff: { TLS: { ports: [443], 'override-destination': true } },
  },
}
