local mihomo = import 'config/lib/mihomo.libsonnet';

mihomo.finalize(mihomo.Tailnet {
  hostname: 'probe-gateway',
  advertiseRoutes: ['192.0.2.0/24'],
  stateDir: 'tailnet',
  interface: 'tailtest0',
})
