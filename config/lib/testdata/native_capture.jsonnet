local mihomo = import 'config/lib/mihomo.libsonnet';

mihomo.finalize(mihomo.NativeCapture {
  mtu: 1420,
  externalUi: null,
  externalUiUrl: null,
  dnsBypassRules: true,
  udpBypass: [],
  udpRejectOutsideDnsBypass: [443, 8443],
  udpBypassDestinations: [
    mihomo.UDPBypassDestination { prefix: '167.254.176.0/21', port: 3478 },
    mihomo.UDPBypassDestination { prefix: '3.23.233.57/32' },
  ],
  sniffer+: {
    parsePureIp: true,
    sniff: {
      TLS: mihomo.Sniffer.Protocol { ports: [443, 8443], overrideDestination: true },
    },
  },
})
