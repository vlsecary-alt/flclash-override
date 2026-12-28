// FlClash V3.2：完整分流 · 地区自动折叠版

const prependRules = [
  // IPv4 内网与回环
  "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
  "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
  "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
  "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",

  // IPv6 内网与回环
  "IP-CIDR6,fc00::/7,DIRECT,no-resolve",
  "IP-CIDR6,fe80::/10,DIRECT,no-resolve",
  "IP-CIDR6,::1/128,DIRECT,no-resolve",

  // 国内 App 直连
  "PROCESS-NAME,com.ss.android.ugc.aweme,DIRECT",
  "PROCESS-NAME,com.tencent.mm,DIRECT",
  "PROCESS-NAME,com.tencent.mobileqq,DIRECT",
  "PROCESS-NAME,com.xingin.xhs,DIRECT",
  "PROCESS-NAME,tv.danmaku.bili,DIRECT",
  "PROCESS-NAME,com.taobao.taobao,DIRECT",
  "PROCESS-NAME,com.jingdong.app.mall,DIRECT",
  "PROCESS-NAME,com.eg.android.AlipayGphone,DIRECT",
  "PROCESS-NAME,com.sankuai.meituan,DIRECT",
  "PROCESS-NAME,com.autonavi.minimap,DIRECT",
  "PROCESS-NAME,com.netease.cloudmusic,DIRECT",

  // 国内域名和 IP
  "GEOSITE,cn,DIRECT",
  "GEOIP,CN,DIRECT"
];

// 国内 DNS：直接连接
const domesticNameservers = [
  "https://dns.alidns.com/dns-query#DIRECT",
  "https://doh.pub/dns-query#DIRECT"
];

// 国外 DNS：由原订阅路由选择出口
const foreignNameservers = [
  "https://1.1.1.1/dns-query",
  "https://1.0.0.1/dns-query"
];

const dnsConfig = {
  "enable": true,
  "listen": "127.0.0.1:1053",
  "ipv6": true,
  "use-system-hosts": false,
  "cache-algorithm": "arc",
  "respect-rules": true,
  "prefer-h3": false,
  "enhanced-mode": "fake-ip",
  "fake-ip-range": "198.18.0.1/16",
  "fake-ip-filter": [
    "+.lan",
    "+.local",
    "+.msftconnecttest.com",
    "+.msftncsi.com",
    "localhost.ptlogin2.qq.com",
    "localhost.sec.qq.com",
    "localhost.work.weixin.qq.com"
  ],

  // DNS 服务器域名的启动解析
  "default-nameserver": [
    "223.5.5.5",
    "119.29.29.29"
  ],

  // 默认国外 DNS，国内域名单独分流
  "nameserver": foreignNameservers,

  // 代理节点域名独立解析
  "proxy-server-nameserver": domesticNameservers,

  "nameserver-policy": {
    "geosite:private,cn,geolocation-cn": domesticNameservers
  }
};


// V2：节点 DNS 兼容增强。
// 参考 MyClash 的分离解析思路；独立实现，不导入第三方脚本。
// 仅在本机配置对象内工作，不读取文件、不发网络请求、不输出凭据。

function asList(value) {
  return Array.isArray(value) ? value : typeof value === "string" ? [value] : [];
}

function asObject(value) {
  return value && typeof value === "object" && !Array.isArray(value) ? value : {};
}

function safeKey(key) {
  return key !== "__proto__" && key !== "constructor" && key !== "prototype"
    && key.length <= 512 && !/[\x00-\x20\x7f]/.test(key);
}

function resolverHost(base) {
  const authority = base.replace(/^[a-z0-9+.-]+:\/\//i, "").split(/[/?]/)[0];
  if (!authority || authority.includes("@")) return "";
  const bracket = authority.match(/^\[([^\]]+)\](?::\d+)?$/);
  if (bracket) return bracket[1].toLowerCase();
  if ((authority.match(/:/g) || []).length > 1) return authority.toLowerCase();
  return authority.replace(/:\d+$/, "").toLowerCase().replace(/\.$/, "");
}

// 不继承本地回环监听地址，避免覆写后 DNS 自己查询自己；
// 仅允许原订阅声明的常用 DNS 协议。已有显式路由保持不变。
function normalizeNodeResolver(value, inheritedDefault) {
  if (typeof value !== "string") return null;
  const raw = value.trim();
  if (!raw || raw.length > 2048 || /[\x00-\x20\x7f]/.test(raw)) return null;
  if (/skip-cert-verify(?:=true|=1|(?=&|$))/i.test(raw)) return null;
  if (raw === "system") return inheritedDefault ? null : raw;
  if (/^dhcp:\/\/[a-z0-9_.-]+$/i.test(raw)) return inheritedDefault ? null : raw;
  const idx = raw.indexOf("#");
  const base = idx < 0 ? raw : raw.slice(0, idx);
  const fragment = idx < 0 ? "" : raw.slice(idx + 1);
  if (base.includes("://") && !/^(?:https|h3|tls|quic|tcp|udp):\/\//i.test(base)) return null;
  const host = resolverHost(base);
  if (!host || !/^[a-z0-9.:%_-]+$/i.test(host)) return null;
  if (host === "localhost" || host.endsWith(".localhost") ||
      /^127(?:\.|$)/.test(host) || host === "0.0.0.0" ||
      host === "::" || host === "::1" ||
      /^0(?::0){6}:1$/.test(host) ||
      /^0(?::0){7}$/.test(host) ||
      /(?:^|:)ffff:(?:127\.|7f[0-9a-f]{2}:)/i.test(host)) return null;
  // 普通 nameserver 中显式走某个代理的 DNS，不提升为节点引导 DNS。
  if (inheritedDefault && fragment && !/^DIRECT(?:&|$)/i.test(fragment)) return null;
  return fragment ? raw : base + "#DIRECT";
}

function resolverList(value, inheritedDefault = false) {
  return [...new Set(asList(value).map(v => normalizeNodeResolver(v, inheritedDefault)).filter(Boolean))];
}

// 当订阅没有独立的节点 DNS 时，仅考虑原配置中非已知公共解析器。
// 这些地址只用于节点解析，不替换普通国内/国外 DNS。
const commonPublicResolvers = new Set([
  "223.5.5.5", "223.6.6.6", "119.29.29.29",
  "114.114.114.114", "114.114.115.115", "1.12.12.12", "120.53.53.53",
  "180.76.76.76", "101.226.4.6", "218.30.118.6",
  "1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3",
  "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112",
  "208.67.222.222", "208.67.220.220", "101.101.101.101", "101.102.103.104",
  "194.242.2.2", "194.242.2.3", "194.242.2.4", "194.242.2.5",
  "dns.alidns.com", "doh.pub", "dot.pub", "doh.360.cn", "dot.360.cn",
  "dns.google", "dns.google.com", "cloudflare-dns.com", "one.one.one.one",
  "security.cloudflare-dns.com", "family.cloudflare-dns.com",
  "dns.quad9.net", "doh.opendns.com", "dns.mullvad.net", "adblock.dns.mullvad.net"
]);

function fallbackSubscriptionResolvers(original) {
  return resolverList(original.nameserver, true).filter(raw => {
    const h = resolverHost(raw.split("#")[0]);
    return h && !commonPublicResolvers.has(h);
  });
}

function normalizeDomain(value) {
  if (typeof value !== "string") return "";
  const domain = value.trim().toLowerCase().replace(/\.$/, "");
  if (domain.length > 253 || domain.includes(":") ||
      /^\d+(?:\.\d+){3}$/.test(domain) || !domain.includes(".")) return "";
  return /^[a-z0-9_-]+(?:\.[a-z0-9_-]+)+$/.test(domain) ? domain : "";
}

// 只将原普通 DNS policy 中确实匹配节点域名的规则复制为精确节点 policy。
// 不把订阅的整个域名策略复制到普通 DNS。
function domainMatchScore(patternValue, domain) {
  const pattern = patternValue.toLowerCase().trim().replace(/\.$/, "");
  if (pattern === domain) return 10000 + pattern.length;
  if (pattern.startsWith("+.")) {
    const suffix = pattern.slice(2);
    return suffix && (domain === suffix || domain.endsWith("." + suffix)) ? 1000 + suffix.length : -1;
  }
  if (pattern.startsWith("*.")) {
    const suffix = pattern.slice(2);
    const end = "." + suffix;
    return domain.endsWith(end) && !domain.slice(0, -end.length).includes(".") ? 500 + suffix.length : -1;
  }
  if (pattern.startsWith(".")) {
    const suffix = pattern.slice(1);
    return suffix && domain.endsWith("." + suffix) ? 1000 + suffix.length : -1;
  }
  return -1;
}

function buildSubscriptionDns(config) {
  const original = asObject(config.dns);
  const out = JSON.parse(JSON.stringify(dnsConfig));

  // 原订阅的 hosts 不修改、不展开，只启用实际已有的 hosts 映射。
  if (Object.keys(asObject(config.hosts)).length > 0) out["use-hosts"] = true;

  const explicitUpstream = resolverList(original["proxy-server-nameserver"]);
  const inferredUpstream = explicitUpstream.length ? [] : fallbackSubscriptionResolvers(original);
  out["proxy-server-nameserver"] = explicitUpstream.length
    ? explicitUpstream
    : inferredUpstream.length ? inferredUpstream : [...domesticNameservers];

  const policy = {};
  // 已经限定为节点 DNS 的 policy，可保留 geosite/rule-set 等原规则，
  // 动态 provider 的真实节点未必能在脚本执行时获得。
  const oldNodePolicy = asObject(original["proxy-server-nameserver-policy"]);
  for (const key of Object.keys(oldNodePolicy)) {
    if (!safeKey(key)) continue;
    const list = resolverList(oldNodePolicy[key]);
    if (list.length) policy[key] = list;
  }

  const domains = [...new Set((Array.isArray(config.proxies) ? config.proxies : [])
    .map(proxy => normalizeDomain(proxy && proxy.server)).filter(Boolean))];
  const oldGeneralPolicy = asObject(original["nameserver-policy"]);
  const previousKeys = Object.keys(policy);
  const ambiguousNodePolicy = previousKeys.some(k =>
    k === "*" || /^(geosite|rule-set):/i.test(k) || (k.includes("*") && !k.startsWith("*.")));

  // 已有明确节点 policy 优先；复杂节点规则不做猜测性覆盖。
  if (!ambiguousNodePolicy) {
    for (const domain of domains) {
      if (previousKeys.some(k => domainMatchScore(k, domain) >= 0)) continue;
      let bestScore = -1;
      let bestResolvers = null;
      for (const key of Object.keys(oldGeneralPolicy)) {
        if (!safeKey(key)) continue;
        const score = domainMatchScore(key, domain);
        if (score <= bestScore || score < 0) continue;
        const list = resolverList(oldGeneralPolicy[key]);
        if (list.length) {
          bestScore = score;
          bestResolvers = list;
        }
      }
      if (bestResolvers) policy[domain] = bestResolvers;
    }
  }

  if (Object.keys(policy).length > 0) out["proxy-server-nameserver-policy"] = policy;

  // 仅保留属于当前已知节点的旧 Fake-IP 例外，不复制全局例外或 rule 模式。
  if (!original["fake-ip-filter-mode"] || original["fake-ip-filter-mode"] === "blacklist") {
    const oldFilter = asList(original["fake-ip-filter"]).filter(v => typeof v === "string");
    for (const domain of domains) {
      if (oldFilter.some(v => domainMatchScore(v, domain) >= 0)) out["fake-ip-filter"].push(domain);
    }
  }
  out["fake-ip-filter"] = [...new Set(out["fake-ip-filter"])];
  return out;
}


// ---------------------------------------------------------------------
// FlClash V3 完整分流 · 统一功能配置
// V2 基线的节点 DNS 与 hosts 兼容机制保留。
// 默认保留原订阅节点、代理组、规则与 MATCH，不生成新节点或修改认证信息。
// 以下开关均仅改变 V3 自己的新增功能。关闭增强模式可恢复 V2 风格。
// ---------------------------------------------------------------------
const V3_OPTIONS = {
  enhanced: true,             // 完整策略组/服务分流总开关
  regionGroups: true,         // 按已知节点名称生成地区组
  regionAutoTest: true,       // 仅有 >=2 个节点的地区生成懒加载测速组
  maxAutoNodes: 30,           // 每个地区的自动测速上限，手动组保留全部匹配节点
  serviceGroups: true,        // AI、Google、YouTube 等独立服务组
  serviceDns: true,           // 服务 DNS 经对应的代理组（定向 DoH）
  lanSystemDns: true,         // 私有域名使用系统 DNS，不把 LAN 名称发给公共 DNS
  icons: true,                // Qure 静态 HTTPS 图标，仅用于新增组
  adBlock: false,             // 可开启轻量去广告；默认不改原订阅广告行为
  remoteRuleSets: false,      // 可开启 OpenAI 规则集；需要联网下载规则（默认离线可加载）
  routeUnknownViaV3: false    // false：原订阅 MATCH 保持不变；true：交给 V3 全球代理
};

// 代理组图标索引已对照 Koolson/Qure 的 QureColor.json 核实。
// 图标资源仅用于私人客户端显示，不执行图标库中的脚本。
const V3_ICON_ROOT = "https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/";
const V3_HEALTH_URL = "https://www.gstatic.com/generate_204";
const V3_REGIONS = [
  { label: "香港", icon: "Hong_Kong.png", match: /🇭🇰|香港|港区|Hong[\s_-]*Kong|(?:^|[^a-z])(?:HK|HKG)(?:$|[^a-z])/i },
  { label: "日本", icon: "Japan.png", match: /🇯🇵|日本|东京|大阪|Japan|(?:^|[^a-z])(?:JP|JPN)(?:$|[^a-z])/i },
  { label: "美国", icon: "United_States.png", match: /🇺🇸|美国|洛杉矶|纽约|西雅图|United[\s_-]*States|(?:^|[^a-z])(?:US|USA)(?:$|[^a-z])/i },
  { label: "新加坡", icon: "Singapore.png", match: /🇸🇬|新加坡|狮城|Singapore|(?:^|[^a-z])(?:SG|SGP)(?:$|[^a-z])/i },
  { label: "台湾", icon: "Taiwan.png", match: /🇹🇼|台湾|臺灣|台北|Taiwan|(?:^|[^a-z])(?:TW|TWN)(?:$|[^a-z])/i },
  { label: "韩国", icon: "Korea.png", match: /🇰🇷|韩国|韓國|首尔|Korea|(?:^|[^a-z])(?:KR|KOR)(?:$|[^a-z])/i },
  { label: "英国", icon: "United_Kingdom.png", match: /🇬🇧|英国|伦敦|United[\s_-]*Kingdom|(?:^|[^a-z])(?:UK|GB|GBR)(?:$|[^a-z])/i },
  { label: "德国", icon: "Germany.png", match: /🇩🇪|德国|法兰克福|Germany|(?:^|[^a-z])(?:DE|DEU)(?:$|[^a-z])/i }
];

// 顺序重要：较专用的域名在其上层服务之前。
// 默认只使用本地声明的明确域名；不声称覆盖服务的所有 CDN/IP。
const V3_SERVICES = [
  { label: "AI", icon: "AI.png", domains: ["openai.com","chatgpt.com","oaistatic.com","oaiusercontent.com","anthropic.com","claude.ai","claude.com","gemini.google.com","generativelanguage.googleapis.com","aistudio.google.com","ai.google.dev","perplexity.ai","grok.com","x.ai"] },
  { label: "YouTube", icon: "YouTube.png", domains: ["youtube.com","youtu.be","youtube-nocookie.com","googlevideo.com","ytimg.com","youtubei.googleapis.com","youtube.googleapis.com"] },
  { label: "Telegram", icon: "Telegram.png", domains: ["telegram.org","telegram.me","t.me","telegra.ph","telegram-cdn.org","telesco.pe"] },
  { label: "GitHub", icon: "GitHub.png", domains: ["github.com","github.io","githubusercontent.com","githubassets.com","ghcr.io","githubcopilot.com"] },
  { label: "Netflix", icon: "Netflix.png", domains: ["netflix.com","nflxvideo.net","nflximg.net","nflxso.net","nflxext.com"] },
  { label: "Spotify", icon: "Spotify.png", domains: ["spotify.com","spotifycdn.com","scdn.co","spotifycdn.net"] },
  { label: "X", icon: "Twitter.png", domains: ["x.com","twitter.com","twimg.com","t.co"] },
  { label: "Meta", icon: "Facebook.png", domains: ["facebook.com","fbcdn.net","instagram.com","cdninstagram.com","threads.net","threads.com","whatsapp.com","whatsapp.net","messenger.com"] },
  { label: "Google", icon: "Google.png", domains: ["google.com","googleapis.com","gstatic.com","googleusercontent.com","gmail.com","ggpht.com","android.com","gvt1.com","gvt2.com","g.co"] },
  { label: "Microsoft", icon: "Microsoft.png", directAllowed: true, domains: ["microsoft.com","live.com","outlook.com","office.com","office365.com","microsoftonline.com","windows.com","azure.com"] },
  { label: "Apple", icon: "Apple.png", directAllowed: true, domains: ["apple.com","icloud.com","mzstatic.com","me.com","apple-cloudkit.com","itunes.com"] }
];

const V3_RESERVED = new Set(["DIRECT","REJECT","REJECT-DROP","PASS","COMPATIBLE","GLOBAL"]);
function v3Unique(items) { return [...new Set(items.filter(v => typeof v === "string" && v.length > 0))]; }
function v3ValidName(v) { return typeof v === "string" && v.trim() && !/[\x00-\x1f\x7f,]/.test(v) && !V3_RESERVED.has(v); }
function v3Icon(group, file) { if (V3_OPTIONS.icons) group.icon = V3_ICON_ROOT + file; return group; }

function v3BuildRouting(config, originalRules, dns) {
  const existingGroups = Array.isArray(config["proxy-groups"]) ? config["proxy-groups"] : [];
  const existingProviders = asObject(config["proxy-providers"]);
  const providerNames = Object.keys(existingProviders).filter(k => safeKey(k) && v3ValidName(k) && existingProviders[k] && typeof existingProviders[k] === "object");
  // 不移除原节点，新增组不把明显的订阅状态提示当作测速节点。
  const validNodes = (Array.isArray(config.proxies) ? config.proxies : []).filter(n =>
    n && v3ValidName(n.name) && typeof n.type === "string" &&
    !/^(?:direct|reject|reject-drop|pass|dns|rematch|compatible)$/i.test(n.type) &&
    !/(?:剩余流量|剩余[：:]|订阅到期|流量到期|到期时间|距离到期|官网地址|客服地址|订阅链接|traffic\s+left|expire(?:s|d)?\s+(?:at|on))/i.test(n.name));
  const nodeNames = v3Unique(validNodes.map(n => n.name));
  const nodeNameSet = new Set(nodeNames);
  const groupByName = new Map(existingGroups.filter(g=>g && v3ValidName(g.name)).map(g=>[g.name,g]));
  const providerNameSet = new Set(providerNames);
  const reservedNames = new Set([
    ...V3_RESERVED, ...existingGroups.map(g=>g&&g.name),
    ...(Array.isArray(config.proxies)?config.proxies.map(p=>p&&p.name):[]),
    ...providerNames
  ]);
  const newGroups = [];
  const extraRules = [];
  const regionGroups = [];
  const serviceTargets = new Map();

  function allocate(label) {
    // 菜单支持 Emoji 名称；远程图标保留为独立 icon 字段。
    const displayNames = {
      "香港": "🇭🇰香港节点",
      "香港自动": "🇭🇰香港自动",
      "日本": "🇯🇵日本节点",
      "日本自动": "🇯🇵日本自动",
      "美国": "🇺🇸美国节点",
      "美国自动": "🇺🇸美国自动",
      "新加坡": "🇸🇬新加坡节点",
      "新加坡自动": "🇸🇬新加坡自动",
      "台湾": "🇹🇼台湾节点",
      "台湾自动": "🇹🇼台湾自动",
      "韩国": "🇰🇷韩国节点",
      "韩国自动": "🇰🇷韩国自动",
      "英国": "🇬🇧英国节点",
      "英国自动": "🇬🇧英国自动",
      "德国": "🇩🇪德国节点",
      "德国自动": "🇩🇪德国自动",
      "其他地区": "🌍其他地区",
      "其他地区自动": "🌍其他地区自动",
      "全部节点": "📦全部节点",
      "全球代理": "🌐全球代理",
      "AI": "🤖AI",
      "YouTube": "📺YouTube",
      "Telegram": "✈️Telegram",
      "GitHub": "🐙GitHub",
      "Netflix": "🎬Netflix",
      "Spotify": "🎵Spotify",
      "X": "𝕏社交平台",
      "Meta": "👥Meta",
      "Google": "🔍Google",
      "Microsoft": "💻Microsoft",
      "Apple": "🍎Apple"
    };
    const base = displayNames[label] || label;
    let name = base, suffix = 2;
    while (reservedNames.has(name)) name = base + "-" + suffix++;
    reservedNames.add(name);
    return name;
  }
  // 选择已有可追溯到真实节点或 provider 的策略组作为兼容默认，
  // 防止误把仅含 DIRECT/REJECT 的订阅组作为海外出口。
  function canProxy(name, seen = new Set()) {
    if (nodeNameSet.has(name)) return true;
    if (seen.has(name) || V3_RESERVED.has(name)) return false;
    const group = groupByName.get(name);
    if (!group) return false;
    const path = new Set(seen); path.add(name);
    if (asList(group.use).some(p=>providerNameSet.has(p))) return true;
    if ((group["include-all"] || group["include-all-proxies"]) && nodeNames.length) return true;
    if ((group["include-all"] || group["include-all-providers"]) && providerNames.length) return true;
    return asList(group.proxies).some(p=>canProxy(p,path));
  }
  const usableOld = existingGroups.filter(g=>g&&v3ValidName(g.name)&&canProxy(g.name)).map(g=>g.name);
  const matchIndex = originalRules.findIndex(r=>typeof r==="string"&&/^MATCH\s*,/i.test(r));
  const originalMatch = matchIndex >= 0 ? originalRules[matchIndex].split(",")[1].trim() : "";
  const preferred = canProxy(originalMatch) ? originalMatch : usableOld[0];
  if (!nodeNames.length && !providerNames.length && !preferred) {
    // 订阅来源异常或为空时不创建空组，不动原配置。
    return null;
  }

  function addSelect(label, proxies, icon, use = []) {
    const members = v3Unique(proxies), providers = v3Unique(use);
    if (!members.length && !providers.length) return null;
    const name = allocate(label);
    const g = { name, type:"select" };
    if (members.length) g.proxies = members;
    if (providers.length) g.use = providers;
    newGroups.push(v3Icon(g,icon));
    return name;
  }
  function addRegion(label, names, icon) {
    const members = v3Unique(names);
    if (!members.length) return;
    let auto = null;
    if (V3_OPTIONS.regionAutoTest && members.length >= 2) {
      auto = allocate(label + "自动");
      newGroups.push(v3Icon({
        name:auto, type:"url-test", proxies:members.slice(0,Math.max(2,V3_OPTIONS.maxAutoNodes)),
        url:V3_HEALTH_URL, interval:600, lazy:true, tolerance:80,
        hidden:true // 只隐藏主代理组入口，父地区组仍保留该自动子组
      },icon));
    }
    const select = addSelect(label,auto?[auto,...members]:members,icon);
    if (select) regionGroups.push(select);
  }
  if (V3_OPTIONS.regionGroups) {
    const bucket = V3_REGIONS.map(()=>[]);
    const other = [];
    for (const name of nodeNames) {
      const index = V3_REGIONS.findIndex(r=>r.match.test(name));
      if (index<0) other.push(name); else bucket[index].push(name);
    }
    for (let i=0;i<V3_REGIONS.length;i++) addRegion(V3_REGIONS[i].label,bucket[i],V3_REGIONS[i].icon);
    addRegion("其他地区",other,"Global.png");
  }

  // 动态 provider 不在 JS 阶段猜节点的国家/地区；在全部节点组中保持动态引用。
  const all = addSelect("全部节点",nodeNames,"Available.png",providerNames);
  const global = addSelect("全球代理",[preferred,...regionGroups,all,...usableOld],"Global.png");
  if (!global) return null;

  // 把国外 DoH 明确送往 V3 全球代理。普通国内 DoH 仍固定直连。
  // 原订阅本身的组如果选中了直连，不能据此承诺零泄漏。
  function foreignFor(group) {
    return foreignNameservers.map(url=>url+"#"+group);
  }
  dns.nameserver = foreignFor(global);

  if (V3_OPTIONS.serviceGroups) {
    for (const service of V3_SERVICES) {
      const target = addSelect(service.label,[global,...regionGroups,all,...(service.directAllowed?["DIRECT"]:[])],service.icon);
      if (!target) continue;
      serviceTargets.set(service.label,target);
      for (const domain of service.domains) {
        extraRules.push("DOMAIN-SUFFIX,"+domain+","+target);
        if (V3_OPTIONS.serviceDns) dns["nameserver-policy"]["+."+domain] = foreignFor(target);
      }
    }
  }

  // 可选去广告只新增明确的常见广告域名；国内 App 仍优先直连。
  const adRules = [];
  if (V3_OPTIONS.adBlock) {
    for (const domain of ["doubleclick.net","googlesyndication.com","googleadservices.com","adnxs.com","adservice.google.com"]) {
      adRules.push("DOMAIN-SUFFIX,"+domain+",REJECT");
    }
  }

  // 只在开关开启时增加外部规则数据，不加载外部 JS。
  // 首次下载由内核经全球代理处理，无法访问 GitHub 时可关闭该开关。
  // 规则来源：blackmatrix7/ios_rule_script、Loyalsoldier/clash-rules。
  const providers = {};
  const usedProviderNames = new Set(Object.keys(asObject(config["rule-providers"])));
  const usedPaths = new Set(Object.values(asObject(config["rule-providers"])).filter(v=>v&&typeof v==="object").map(v=>v.path));
  function addRuleProvider(label,source,behavior,target) {
    let name = "dot_v3_"+label, index = 2;
    while (usedProviderNames.has(name)||usedPaths.has("./ruleset/"+name+".yaml")) name = "dot_v3_"+label+"_"+index++;
    const localPath="./ruleset/"+name+".yaml";
    usedProviderNames.add(name);
    usedPaths.add(localPath);
    providers[name]={type:"http",behavior,format:"yaml",url:source,path:localPath,interval:86400,proxy:global};
    return "RULE-SET,"+name+","+target;
  }
  if (V3_OPTIONS.remoteRuleSets) {
    if (V3_OPTIONS.serviceGroups && serviceTargets.has("AI")) {
      const rule=addRuleProvider("openai","https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/OpenAI/OpenAI.yaml","classical",serviceTargets.get("AI"));
      extraRules.unshift(rule);
    }
    if (V3_OPTIONS.adBlock) {
      adRules.unshift(addRuleProvider("ads","https://raw.githubusercontent.com/Loyalsoldier/clash-rules/release/reject.txt","domain","REJECT"));
    }
  }

  // 默认不改原有规则的相对顺序，也不改最后的 MATCH；
  // 新增规则中，LAN/国内 APP -> 国内域名 -> 轻量广告(可选) -> 国际服务 -> 国内 IP。
  const rulesAfterSource = originalRules.slice();
  if (V3_OPTIONS.routeUnknownViaV3 && matchIndex>=0) rulesAfterSource[matchIndex]="MATCH,"+global;
  return {newGroups,providers,extraRules:adRules.concat(extraRules),rulesAfterSource};
}

function main(config) {
  if (!config || !Array.isArray(config.rules)) throw new Error("订阅缺少有效规则列表");
  const sourceRules = config.rules.slice();
  const dns = buildSubscriptionDns(config);
  const localRules = V3_OPTIONS.lanSystemDns ? ["DOMAIN-SUFFIX,lan,DIRECT","DOMAIN-SUFFIX,local,DIRECT"] : [];
  if (V3_OPTIONS.lanSystemDns) {
    dns["nameserver-policy"]={
      "+.lan":"system",
      "+.local":"system",
      "geosite:private":"system",
      "geosite:cn,geolocation-cn":[...domesticNameservers]
    };
  }
  const result=V3_OPTIONS.enhanced?v3BuildRouting(config,sourceRules,dns):null;
  if (result) {
    config["proxy-groups"]=(Array.isArray(config["proxy-groups"])?config["proxy-groups"]:[]).concat(result.newGroups);
    if (Object.keys(result.providers).length) config["rule-providers"]={...asObject(config["rule-providers"]),...result.providers};
    const prefix=prependRules.slice(0,-2);
    config.rules=prefix.concat(localRules,["GEOSITE,cn,DIRECT"],result.extraRules,["GEOIP,CN,DIRECT"],result.rulesAfterSource);
  } else {
    config.rules=prependRules.concat(localRules,sourceRules);
  }
  config.dns=dns;
  return config;
}

