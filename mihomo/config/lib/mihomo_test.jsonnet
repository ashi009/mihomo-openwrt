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
  helper: 123,
};

local baseProxy = mihomo.Group {
  name: 'Proxy',
  proxies: [baseAuto, mihomo.DIRECT],
};

local basePolicy = mihomo.Policy {
  groups: [baseAuto, baseProxy],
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
    assert !std.objectHas(native, 'extra') && !std.objectHas(native, 'note') : 'extra external fields must not leak into finalize output';
    assert !std.objectHas(native['proxy-groups'][0], 'helper') : 'extra group field must not leak';
    assert !std.objectHas(native['rule-providers'].cn, 'meta') : 'extra ruleset field must not leak';
    assert !std.objectHas(native['proxy-providers'].main, 'owner') : 'extra subscription field must not leak';
    assert native['proxy-groups'][0].type == 'smart' : 'expected AutoGroup to project to smart on Native';
    assert flclash['proxy-groups'][0].type == 'url-test' : 'expected AutoGroup to project to url-test on FlClash';
    assert !std.objectHas(flclash['proxy-groups'][0], 'cost-regex') : 'FlClash must not include smart-only cost-regex';
    assert !std.objectHas(flclash, 'tailnet') : 'FlClash must not include tailnet';
    assert !std.objectHas(flclash.tun, 'capture-policy') : 'FlClash must not include capture-policy';
    assert std.set(std.objectFields(native['rule-providers'])) == std.set(['cn', 'cn-ip']) : 'expected auto-collected rule-providers';
    assert native.tun['route-exclude-address-set'] == ['cn-ip'] : 'expected route-exclude-address-set from policy.routeExcludeSets';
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
        groups: [s],
        routing: [],
        otherwise: s,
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
