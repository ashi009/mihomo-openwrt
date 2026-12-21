// Read-only catalog of upstream .mrs rule-set building blocks.
// Consumers import only the sets they reference; mihomo.libsonnet auto-collects them.

local mihomo = import 'mihomo/config/lib/mihomo.libsonnet';

local metaCubeXGeo = 'https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/';
local quixoticMeta = 'https://raw.githubusercontent.com/QuixoticHeart/rule-set/refs/heads/ruleset/meta/';

{
  metaCubeX:: {
    privateDomain: mihomo.DomainSet { name: 'private-domain', url: metaCubeXGeo + 'geosite/private.mrs' },
    appleCN: mihomo.DomainSet { name: 'apple-cn', url: metaCubeXGeo + 'geosite/apple-cn.mrs' },
    microsoftCN: mihomo.DomainSet { name: 'microsoft-cn', url: metaCubeXGeo + 'geosite/microsoft@cn.mrs' },
    steamCN: mihomo.DomainSet { name: 'steam-cn', url: metaCubeXGeo + 'geosite/steam@cn.mrs' },
    googleGemini: mihomo.DomainSet { name: 'google-gemini', url: metaCubeXGeo + 'geosite/google-gemini.mrs' },
    aiNonCN: mihomo.DomainSet { name: 'ai-non-cn', url: metaCubeXGeo + 'geosite/category-ai-!cn.mrs' },
    netflix: mihomo.DomainSet { name: 'netflix', url: metaCubeXGeo + 'geosite/netflix.mrs' },
    bahamut: mihomo.DomainSet { name: 'bahamut', url: metaCubeXGeo + 'geosite/bahamut.mrs' },
    bilibili: mihomo.DomainSet { name: 'bilibili', url: metaCubeXGeo + 'geosite/bilibili.mrs' },
    cnDomain: mihomo.DomainSet { name: 'cn-domain', url: metaCubeXGeo + 'geosite/cn.mrs' },
    privateIp: mihomo.IpSet { name: 'private-ip', url: metaCubeXGeo + 'geoip/private.mrs' },
    netflixIp: mihomo.IpSet { name: 'netflix-ip', url: metaCubeXGeo + 'geoip/netflix.mrs' },
    cnIp: mihomo.IpSet { name: 'cn-ip', url: metaCubeXGeo + 'geoip/cn.mrs' },
  },

  quixotic:: {
    ai: mihomo.DomainSet { name: 'quixotic-ai', url: quixoticMeta + 'domain/ai.mrs' },
    cnDomain: mihomo.DomainSet { name: 'quixotic-cn-domain', url: quixoticMeta + 'domain/cn.mrs' },
    cnIp: mihomo.IpSet { name: 'quixotic-cn-ip', url: quixoticMeta + 'ipcidr/cn.mrs' },
  },

  awavenue:: {
    ads: mihomo.DomainSet {
      name: 'awavenue-ads',
      url: 'https://raw.githubusercontent.com/TG-Twilight/AWAvenue-Ads-Rule/main/Filters/AWAvenue-Ads-Rule-Clash.mrs',
    },
  },
}
