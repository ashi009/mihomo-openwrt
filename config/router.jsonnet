local mihomo = import 'config/lib/mihomo.libsonnet';

// Supply provider/rule policy as base. This file contains no subscriptions or keys.
function(base, lanInterfaces=['br-lan'], stateDir='tailnet', authKeyFile='')
  local hasCN = std.objectHas(std.get(base, 'rule-providers', {}), 'cn-domain');
  local cp = (mihomo.NativeCapture {
    lanInterfaces: lanInterfaces,
    dnsBypassDomainSet: if hasCN then 'cn-domain' else null,
  }).mihomo_;
  local tn = (mihomo.Tailnet {
    stateDir: stateDir,
    authKeyFile: authKeyFile,
    advertiseInterfaces: lanInterfaces,
  }).mihomo_;
  local dns = std.get(base, 'dns', {});
  mihomo.finalize(base + cp + tn + {
    dns: dns + cp.dns + tn.dns + {
      'fake-ip-filter': std.set(std.get(dns, 'fake-ip-filter', []) + tn.dns['fake-ip-filter']),
      'nameserver-policy': std.get(dns, 'nameserver-policy', {}) + tn.dns['nameserver-policy'],
    },
  })
