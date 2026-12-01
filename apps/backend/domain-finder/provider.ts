import { isIPv4, isIPv6 } from "node:net";
import { TtlCache } from "./cache.js";
import { isPrivateIp, resolveTxt, reverseDns } from "./dns.js";
import type { AsnInfo, ProviderCategory, ProviderInfo } from "./types.js";

interface SignatureRule {
  name: string;
  category: ProviderCategory;
  pattern: RegExp;
}

const CNAME_RULES: SignatureRule[] = [
  { name: "Cloudflare", category: "cdn", pattern: /(?:^|\.)(?:cloudflare\.net|cloudflare\.com|cdn\.cloudflare\.net|workers\.dev|pages\.dev)$/i },
  { name: "AWS CloudFront", category: "cdn", pattern: /(?:^|\.)cloudfront\.net$/i },
  { name: "AWS", category: "cloud", pattern: /(?:^|\.)(?:amazonaws\.com|awsglobalaccelerator\.com|elasticbeanstalk\.com)$/i },
  { name: "Google Cloud", category: "cloud", pattern: /(?:^|\.)(?:googleusercontent\.com|appspot\.com|run\.app|ghs\.googlehosted\.com|googlehosted\.com|gcp\.gvt2\.com)$/i },
  { name: "Azure Front Door / CDN", category: "cdn", pattern: /(?:^|\.)(?:azureedge\.net|azurefd\.net|trafficmanager\.net)$/i },
  { name: "Microsoft Azure", category: "cloud", pattern: /(?:^|\.)(?:azurewebsites\.net|cloudapp\.azure\.com|azure\.com|windows\.net)$/i },
  { name: "Fastly", category: "cdn", pattern: /(?:^|\.)(?:fastly\.net|fastlylb\.net)$/i },
  { name: "Akamai", category: "cdn", pattern: /(?:^|\.)(?:akamaiedge\.net|akamai\.net|edgekey\.net|edgesuite\.net|akamaized\.net)$/i },
  { name: "Vercel", category: "cloud", pattern: /(?:^|\.)(?:vercel-dns\.com|vercel\.app|now\.sh)$/i },
  { name: "Netlify", category: "cloud", pattern: /(?:^|\.)(?:netlify\.app|netlify\.com|netlifyglobalcdn\.com)$/i },
  { name: "GitHub Pages", category: "hosting", pattern: /(?:^|\.)github\.io$/i },
  { name: "Heroku", category: "cloud", pattern: /(?:^|\.)(?:herokuapp\.com|herokudns\.com)$/i },
  { name: "Fly.io", category: "cloud", pattern: /(?:^|\.)(?:fly\.dev|fly\.io)$/i },
  { name: "Render", category: "cloud", pattern: /(?:^|\.)onrender\.com$/i },
  { name: "Shopify", category: "hosting", pattern: /(?:^|\.)(?:myshopify\.com|shops\.myshopify\.com)$/i },
  { name: "DigitalOcean", category: "cloud", pattern: /(?:^|\.)(?:digitaloceanspaces\.com|ondigitalocean\.app)$/i },
  { name: "Alibaba Cloud", category: "cloud", pattern: /(?:^|\.)(?:aliyuncs\.com|alikunlun\.com|kunluncan\.com)$/i },
  { name: "Tencent Cloud", category: "cloud", pattern: /(?:^|\.)(?:qcloud\.com|cdn\.dnsv1\.com|myqcloud\.com)$/i },
  { name: "Imperva / Incapsula", category: "cdn", pattern: /(?:^|\.)incapdns\.net$/i },
  { name: "Sucuri", category: "cdn", pattern: /(?:^|\.)sucuri\.net$/i },
];

const HEADER_RULES: Array<{
  header: string;
  pattern?: RegExp;
  name: string;
  category: ProviderCategory;
}> = [
  { header: "cf-ray", name: "Cloudflare", category: "cdn" },
  { header: "server", pattern: /cloudflare/i, name: "Cloudflare", category: "cdn" },
  { header: "x-amz-cf-id", name: "AWS CloudFront", category: "cdn" },
  { header: "x-amz-cf-pop", name: "AWS CloudFront", category: "cdn" },
  { header: "via", pattern: /cloudfront/i, name: "AWS CloudFront", category: "cdn" },
  { header: "x-amz-request-id", name: "AWS", category: "cloud" },
  { header: "server", pattern: /AmazonS3|awselb/i, name: "AWS", category: "cloud" },
  { header: "x-vercel-id", name: "Vercel", category: "cloud" },
  { header: "server", pattern: /^vercel$/i, name: "Vercel", category: "cloud" },
  { header: "x-nf-request-id", name: "Netlify", category: "cloud" },
  { header: "server", pattern: /^netlify$/i, name: "Netlify", category: "cloud" },
  { header: "x-fastly-request-id", name: "Fastly", category: "cdn" },
  { header: "x-served-by", pattern: /^cache-/i, name: "Fastly", category: "cdn" },
  { header: "x-akamai-transformed", name: "Akamai", category: "cdn" },
  { header: "akamai-grn", name: "Akamai", category: "cdn" },
  { header: "server", pattern: /AkamaiGHost/i, name: "Akamai", category: "cdn" },
  { header: "x-azure-ref", name: "Azure Front Door / CDN", category: "cdn" },
  { header: "x-ms-request-id", name: "Microsoft Azure", category: "cloud" },
  { header: "x-cloud-trace-context", name: "Google Cloud", category: "cloud" },
  { header: "server", pattern: /Google Frontend|gws|gse/i, name: "Google Cloud", category: "cloud" },
  { header: "fly-request-id", name: "Fly.io", category: "cloud" },
  { header: "x-github-request-id", name: "GitHub Pages", category: "hosting" },
  { header: "x-render-origin-server", name: "Render", category: "cloud" },
  { header: "x-sucuri-id", name: "Sucuri", category: "cdn" },
];

const ASN_ORG_RULES: SignatureRule[] = [
  { name: "Cloudflare", category: "cdn", pattern: /cloudflare/i },
  { name: "AWS", category: "cloud", pattern: /amazon|aws/i },
  { name: "Google Cloud", category: "cloud", pattern: /google/i },
  { name: "Microsoft Azure", category: "cloud", pattern: /microsoft/i },
  { name: "Fastly", category: "cdn", pattern: /fastly/i },
  { name: "Akamai", category: "cdn", pattern: /akamai|linode/i },
  { name: "DigitalOcean", category: "cloud", pattern: /digitalocean/i },
  { name: "Oracle Cloud", category: "cloud", pattern: /oracle/i },
  { name: "Hetzner", category: "hosting", pattern: /hetzner/i },
  { name: "OVHcloud", category: "cloud", pattern: /\bovh\b/i },
  { name: "Vultr", category: "cloud", pattern: /vultr|choopa/i },
  { name: "Alibaba Cloud", category: "cloud", pattern: /alibaba|aliyun/i },
  { name: "Tencent Cloud", category: "cloud", pattern: /tencent/i },
  { name: "Vercel", category: "cloud", pattern: /vercel/i },
  { name: "Fly.io", category: "cloud", pattern: /fly\.io/i },
  { name: "GitHub", category: "hosting", pattern: /github/i },
  { name: "Shopify", category: "hosting", pattern: /shopify/i },
];

// 30-minute TTL cache for IP -> ASN and ASN -> Org lookups
const ipAsnCache = new TtlCache<AsnInfo | null>({
  maxEntries: 2000,
  defaultTtlMs: 30 * 60 * 1000,
});

const asnOrgCache = new TtlCache<string | null>({
  maxEntries: 1000,
  defaultTtlMs: 60 * 60 * 1000,
});

const ptrCache = new TtlCache<string | null>({
  maxEntries: 2000,
  defaultTtlMs: 30 * 60 * 1000,
});

function expandIPv6(ip: string): string {
  const [leftRaw, rightRaw] = ip.split("::");
  const left = leftRaw ? leftRaw.split(":") : [];
  const right = rightRaw !== undefined ? (rightRaw ? rightRaw.split(":") : []) : [];
  const missing = rightRaw !== undefined ? 8 - (left.length + right.length) : 0;
  const full = [
    ...left,
    ...Array.from({ length: Math.max(0, missing) }, () => "0"),
    ...right,
  ];
  return full.map((g) => g.padStart(4, "0")).join("");
}

/**
 * Lookup ASN & Organization via Team Cymru DNS (free, no API key, native DNS TXT).
 * IPv4: <reversed-octets>.origin.asn.cymru.com
 * IPv6: <reversed-nibbles>.origin6.asn.cymru.com
 * Org:  AS<num>.asn.cymru.com
 */
export async function lookupAsnByIp(ip: string): Promise<AsnInfo | undefined> {
  if (isPrivateIp(ip)) return undefined;

  const cached = ipAsnCache.get(ip);
  if (cached !== undefined) {
    return cached ?? undefined;
  }

  let queryName: string;
  if (isIPv4(ip)) {
    queryName = `${ip.split(".").reverse().join(".")}.origin.asn.cymru.com`;
  } else if (isIPv6(ip)) {
    const nibbles = expandIPv6(ip).split("").reverse().join(".");
    queryName = `${nibbles}.origin6.asn.cymru.com`;
  } else {
    return undefined;
  }

  const originRecords = await resolveTxt(queryName);
  const first = originRecords[0];
  if (!first) {
    ipAsnCache.set(ip, null);
    return undefined;
  }

  // Format: "13335 | 104.16.0.0/13 | US | arin | 2014-03-28"
  const asnStr = first.split("|")[0]?.trim().split(/\s+/)[0];
  const asnNum = Number(asnStr);
  if (!Number.isInteger(asnNum) || asnNum <= 0) {
    ipAsnCache.set(ip, null);
    return undefined;
  }

  let org = asnOrgCache.get(String(asnNum));
  if (org === undefined) {
    const descRecords = await resolveTxt(`AS${asnNum}.asn.cymru.com`);
    // Format: "13335 | US | arin | 2010-07-14 | CLOUDFLARENET, US"
    const parsedOrg = descRecords[0]?.split("|")[4]?.trim() || null;
    asnOrgCache.set(String(asnNum), parsedOrg);
    org = parsedOrg;
  }

  const info: AsnInfo = { number: asnNum, org: org ?? `AS${asnNum}` };
  ipAsnCache.set(ip, info);
  return info;
}

async function lookupPtrCached(ip: string): Promise<string | undefined> {
  if (isPrivateIp(ip)) return undefined;
  const cached = ptrCache.get(ip);
  if (cached !== undefined) return cached ?? undefined;
  const ptr = await reverseDns(ip);
  ptrCache.set(ip, ptr ?? null);
  return ptr;
}

/**
 * Identify Cloud Provider / CDN using multi-signal matching:
 * 1. CNAME suffix signatures (high confidence, zero extra network cost)
 * 2. HTTP response headers captured during liveness check (high confidence)
 * 3. Team Cymru DNS ASN + PTR fallback (medium confidence, cached per IP)
 */
export async function detectProvider(options: {
  cname: string[];
  headers: Record<string, string>;
  ipv4: string[];
  ipv6: string[];
}): Promise<ProviderInfo> {
  const { cname, headers, ipv4, ipv6 } = options;
  const signals: string[] = [];

  let matchedName: string | null = null;
  let matchedCategory: ProviderCategory = "unknown";
  let confidence: "high" | "medium" | "low" = "low";

  // 1. CNAME matching
  for (const target of cname) {
    for (const rule of CNAME_RULES) {
      if (rule.pattern.test(target)) {
        signals.push(`cname:${target}`);
        if (!matchedName) {
          matchedName = rule.name;
          matchedCategory = rule.category;
          confidence = "high";
        }
        break;
      }
    }
  }

  // 2. HTTP Header matching
  for (const rule of HEADER_RULES) {
    const value = headers[rule.header];
    if (!value) continue;
    if (!rule.pattern || rule.pattern.test(value)) {
      signals.push(`header:${rule.header}=${value.slice(0, 48)}`);
      if (!matchedName) {
        matchedName = rule.name;
        matchedCategory = rule.category;
        confidence = "high";
      }
    }
  }

  // 3. Fallback to Team Cymru DNS ASN & PTR on primary public IP if not yet matched
  const primaryIp = [...ipv4, ...ipv6].find((ip) => !isPrivateIp(ip));
  let asn: AsnInfo | undefined;
  let ptr: string | undefined;

  if (!matchedName && primaryIp) {
    [asn, ptr] = await Promise.all([
      lookupAsnByIp(primaryIp),
      lookupPtrCached(primaryIp),
    ]);

    if (asn) {
      signals.push(`asn:AS${asn.number} (${asn.org})`);
      for (const rule of ASN_ORG_RULES) {
        if (rule.pattern.test(asn.org)) {
          matchedName = rule.name;
          matchedCategory = rule.category;
          confidence = "medium";
          break;
        }
      }
      if (!matchedName) {
        matchedName = asn.org;
        matchedCategory = "hosting";
        confidence = "low";
      }
    }

    if (ptr) {
      signals.push(`ptr:${ptr}`);
      if (confidence === "low") {
        for (const rule of CNAME_RULES) {
          if (rule.pattern.test(ptr)) {
            matchedName = rule.name;
            matchedCategory = rule.category;
            confidence = "medium";
            break;
          }
        }
      }
    }
  }

  return {
    name: matchedName,
    category: matchedCategory,
    confidence,
    asn,
    ptr,
    signals,
  };
}
