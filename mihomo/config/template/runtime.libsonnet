// Pure runtime skeletons for supported Mihomo targets.
// Keep business groups, airport filters, and upstream rule URLs out of this file.

local mihomo = import 'mihomo/config/lib/mihomo.libsonnet';

local FlClash = mihomo.Config {
  useSmart: false,
  localProxyPort: 7890,
  excludeTunCidrs: ['100.64.0.0/10', '100.100.100.100/32'],
};

local Native = mihomo.Config {
  local vars = self,

  lanInterfaces:: ['br-lan'],
  useSmart: true,
  apiTlsAddress: ':9443',
  tailnet: mihomo.Tailnet { advertiseInterfaces: vars.lanInterfaces },
  capture: mihomo.NativeCapture {
    lanInterfaces: vars.lanInterfaces,
    dashboard: false,
    mtu: 1420,
    rejectForeignUdpPorts: [443, 8443],
    sniffPureIp: true,
    sniffTlsPorts: [443, 8443],
  },
  lanNameservers: ['127.0.0.1:53'],
  fakeIpBypassDomains: ['*', '+.lan', '+.local', '+.ts.net'],
};

{
  FlClash:: FlClash,
  Native:: Native,
}
