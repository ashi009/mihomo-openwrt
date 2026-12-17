local mihomo = import 'mihomo/config/lib/mihomo.libsonnet';

local manifest = std.parseYaml(importstr 'mihomo/config/rules/manifest.yaml');
local defaultBaseUrl = 'https://cdn.jsdelivr.net/gh/ashi009/mihomo-openwrt@rules';

local providerForSet(set, baseUrl, dir) =
  local file = set.name + '.mrs';
  if set.behavior == 'domain' then
    if dir != null then mihomo.FileDomainSet { path: dir + '/' + file }
    else mihomo.DomainSet { url: baseUrl + '/' + file, path: 'ruleset/' + file }
  else if set.behavior == 'ipcidr' then
    if dir != null then mihomo.FileIpSet { path: dir + '/' + file }
    else mihomo.IpSet { url: baseUrl + '/' + file, path: 'ruleset/' + file }
  else
    error 'unsupported behavior for set ' + set.name + ': ' + set.behavior;

local providers(baseUrl=defaultBaseUrl, dir=null) = {
  [s.name]: providerForSet(s, baseUrl, dir)
  for s in manifest.sets
};

{
  defaultBaseUrl:: defaultBaseUrl,
  manifest:: manifest,
  providers:: providers,
}
