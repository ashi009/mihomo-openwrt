local mihomo = import 'mihomo/config/lib/mihomo.libsonnet';
local runtime = import 'mihomo/config/template/runtime.libsonnet';

local caseName = std.extVar('case');

local baseDomain = mihomo.DomainSet {
  url: 'https://rules.example.invalid/cn.mrs',
  meta: 'external',
};

local baseIp = mihomo.IpSet {
  url: 'https://rules.example.invalid/cn-ip.mrs',
};

local baseAuto = mihomo.AutoGroup {
  name: 'Auto',
  providers: ['main'],
  expectedStatus: '200',
  helper: 123,
};

local baseProxy = mihomo.Group {
  name: 'Proxy',
  proxies: [baseAuto, mihomo.DIRECT],
};

local basePolicy = mihomo.Policy {
  routing: [
    { domains: ['+.ts.net', 'api.example.com'], to: mihomo.DIRECT },
    { set: baseDomain, to: mihomo.DIRECT },
    { set: baseIp, to: mihomo.DIRECT, noResolve: true },
  ],
  otherwise: baseProxy,
  domesticRuleSets: [baseDomain],
  routeExcludeSets: [baseIp],
  note: 'ignored',
};

local baseSubs = {
  main: mihomo.Subscription {
    url: 'https://subscription.example.invalid/clash',
    owner: 'team',
  },
};

local cases = {
  valid:
    local native = mihomo.finalize(runtime.Native {
      policy: basePolicy,
      subscriptions: baseSubs,
      extra: 'ignored',
    });
    local flclash = mihomo.finalize(runtime.FlClash {
      policy: basePolicy,
      subscriptions: baseSubs,
    });
    local nativeAuto = [g for g in native['proxy-groups'] if g.name == 'Auto'][0];
    local flclashAuto = [g for g in flclash['proxy-groups'] if g.name == 'Auto'][0];
    local nativeSelect = [g for g in native['proxy-groups'] if g.name == 'Proxy'][0];
    assert std.set([g.name for g in native['proxy-groups']]) == std.set(['Auto', 'Proxy']) : 'expected auto-collected proxy-groups';
    assert !std.objectHas(native, 'extra') && !std.objectHas(native, 'note') : 'extra external fields must not leak into finalize output';
    assert !std.objectHas(nativeAuto, 'helper') : 'extra group field must not leak';
    assert nativeAuto['expected-status'] == '200' : 'expected expected-status on Native AutoGroup';
    assert flclashAuto['expected-status'] == '200' : 'expected expected-status on FlClash AutoGroup';
    assert !std.objectHas(nativeSelect, 'expected-status') : 'select group must not emit expected-status';
    assert !std.objectHas(native['rule-providers'].cn, 'meta') : 'extra ruleset field must not leak';
    assert !std.objectHas(native['proxy-providers'].main, 'owner') : 'extra subscription field must not leak';
    assert nativeAuto.type == 'smart' : 'expected AutoGroup to project to smart on Native';
    assert flclashAuto.type == 'url-test' : 'expected AutoGroup to project to url-test on FlClash';
    assert !std.objectHas(flclashAuto, 'cost-regex') : 'FlClash must not include smart-only cost-regex';
    assert !std.objectHas(flclash, 'tailnet') : 'FlClash must not include tailnet';
    assert !std.objectHas(flclash.tun, 'capture-policy') : 'FlClash must not include capture-policy';
    assert std.set(std.objectFields(native['rule-providers'])) == std.set(['cn', 'cn-ip']) : 'expected auto-collected rule-providers';
    assert native.tun['route-exclude-address-set'] == ['cn-ip'] : 'expected route-exclude-address-set from policy.routeExcludeSets';
    assert !std.objectHas(native, 'tcp-concurrent') && !std.objectHas(flclash, 'tcp-concurrent') : 'tcp-concurrent should stay at Mihomo default';
    local nativeIPv6 = mihomo.finalize(runtime.Native {
      policy: basePolicy,
      subscriptions: baseSubs,
      capture+: { ipv6: true },
    });
    assert native.ipv6 == false : 'expected ipv6 false by default on Native';
    assert native.dns.ipv6 == false : 'expected dns.ipv6 false by default on Native';
    assert nativeIPv6.ipv6 == true && nativeIPv6.dns.ipv6 == true : 'expected capture.ipv6 override to enable both ipv6 and dns.ipv6';
    assert !std.objectHas(flclash, 'ipv6') : 'FlClash should not override top-level ipv6';
    assert native.rules == [
      'DOMAIN-SUFFIX,ts.net,DIRECT',
      'DOMAIN,api.example.com,DIRECT',
      'RULE-SET,cn,DIRECT',
      'RULE-SET,cn-ip,DIRECT,no-resolve',
      'MATCH,Proxy',
    ] : 'unexpected rendered rules: ' + std.manifestJson(native.rules);
    { ok: true },

  phase_order: mihomo.finalize(runtime.Native {
    policy: basePolicy {
      routing: [
        { set: baseIp, to: mihomo.DIRECT, noResolve: true },
        { set: baseDomain, to: mihomo.DIRECT },
      ],
    },
    subscriptions: baseSubs,
  }),

  no_resolve_domain: mihomo.finalize(runtime.Native {
    policy: basePolicy {
      routing: [{ set: baseDomain, to: mihomo.DIRECT, noResolve: true }],
    },
    subscriptions: baseSubs,
  }),

  smart_in_flclash:
    local s = mihomo.SmartGroup { name: 'Smart', providers: ['main'] };
    mihomo.finalize(runtime.FlClash {
      policy: mihomo.Policy {
        routing: [],
        otherwise: s,
      },
      subscriptions: baseSubs,
    }),

  group_collision:
    local g1 = mihomo.Group { name: 'Dup', proxies: [mihomo.DIRECT] };
    local g2 = mihomo.Group { name: 'Dup', proxies: [mihomo.REJECT] };
    mihomo.finalize(runtime.Native {
      policy: mihomo.Policy {
        routing: [{ set: baseDomain, to: g1 }],
        otherwise: g2,
      },
      subscriptions: baseSubs,
    }),

  ruleset_collision:
    local otherCn = mihomo.DomainSet { url: 'https://other.example.invalid/cn.mrs' };
    mihomo.finalize(runtime.Native {
      policy: basePolicy {
        routing: [
          { set: baseDomain, to: mihomo.DIRECT },
          { set: otherCn, to: mihomo.REJECT },
        ],
      },
      subscriptions: baseSubs,
    }),

  match_in_routing: mihomo.finalize(runtime.Native {
    policy: basePolicy {
      routing: [{ match: baseProxy }],
    },
    subscriptions: baseSubs,
  }),
};

cases[caseName]
