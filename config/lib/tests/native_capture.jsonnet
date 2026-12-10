local mihomo = import 'lib/mihomo.libsonnet';

mihomo.finalize(mihomo.NativeCapture {
  mtu: 1420,
  externalUi: null,
  externalUiUrl: null,
  capturePolicy: {
    'dns-bypass-rules': true,
    'udp-bypass': [],
    'udp-reject-outside-dns-bypass': [443, 8443],
    'udp-bypass-destinations': [
      mihomo.UDPBypassDestination { prefix: '167.254.176.0/21', port: 3478 },
      mihomo.UDPBypassDestination { prefix: '3.23.233.57/32' },
    ],
  },
  sniffer: {
    'parse-pure-ip': true,
    sniff: { TLS: mihomo.SniffProtocol { ports: [443, 8443], 'override-destination': true } },
  },
})
