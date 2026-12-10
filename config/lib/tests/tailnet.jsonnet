local mihomo = import 'lib/mihomo.libsonnet';

mihomo.finalize(mihomo.Tailnet {
  advertiseInterfaces: ['br-lan'],
})
