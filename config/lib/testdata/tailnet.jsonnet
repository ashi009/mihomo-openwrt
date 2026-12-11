local mihomo = import 'config/lib/mihomo.libsonnet';

mihomo.finalize(mihomo.Tailnet {
  advertiseInterfaces: ['br-lan'],
})
