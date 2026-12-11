local mihomo = import 'config/lib/mihomo.libsonnet';

mihomo.finalize(mihomo.NativeCapture {
  mtu: 1420,
  dashboard: false,
  bypassMatchedRules: true,
  rejectForeignUdpPorts: [443, 8443],
  directUdpDestinations: [
    { prefix: '167.254.176.0/21', port: 3478 },
    { prefix: '3.23.233.57/32' },
  ],
  sniffPureIp: true,
  sniffTlsPorts: [443, 8443],
})
