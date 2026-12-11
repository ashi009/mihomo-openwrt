local mihomo = import 'config/lib/mihomo.libsonnet';

// Supply provider/rule policy as base. This file contains no subscriptions or keys.
function(base, lanInterfaces=['br-lan'], stateDir='tailnet', authKeyFile='')
  mihomo.finalize(mihomo.Overlay {
    base: base,
    capture: mihomo.NativeCapture { lanInterfaces: lanInterfaces },
    tailnet: mihomo.Tailnet {
      stateDir: stateDir,
      authKeyFile: authKeyFile,
      advertiseInterfaces: lanInterfaces,
    },
  })
