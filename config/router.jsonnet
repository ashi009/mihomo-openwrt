local mihomo = import 'config/lib/mihomo.libsonnet';

// Supply provider/rule policy as base. This file contains no subscriptions or keys.
function(base, lanInterfaces=['br-lan'], stateDir='tailnet', authKeyFile='')
  local cp = mihomo.finalize(mihomo.NativeCapture {
    lanInterfaces: lanInterfaces,
  });
  local tn = mihomo.finalize(mihomo.Tailnet {
    stateDir: stateDir,
    authKeyFile: authKeyFile,
    advertiseInterfaces: lanInterfaces,
  });
  local baseRaw = mihomo.finalize(base);
  local dns = std.get(baseRaw, 'dns', {});
  baseRaw + cp + tn + {
    dns: dns + cp.dns + tn.dns + {
      'fake-ip-filter': std.set(std.get(dns, 'fake-ip-filter', []) + tn.dns['fake-ip-filter']),
      'nameserver-policy': std.get(dns, 'nameserver-policy', {}) + tn.dns['nameserver-policy'],
    },
  }
