import { TtlCache } from "./cache.js";
import { normalizeDomain } from "./dns.js";
import type { DiscoverySourceStatus, SubdomainSource } from "./types.js";
import { COMMON_SUBDOMAINS } from "./wordlist.js";

export interface CandidateSubdomain {
  domain: string;
  source: SubdomainSource;
}

export interface DiscoveryResult {
  candidates: CandidateSubdomain[];
  totalDiscovered: number;
  sources: DiscoverySourceStatus[];
}

interface CrtShEntry {
  name_value?: string;
}

// 10-minute TTL cache for free passive sources to avoid rate-limiting on repeated scans
const passiveCache = new TtlCache<string[]>({
  maxEntries: 200,
  defaultTtlMs: 10 * 60 * 1000,
});

function isSubdomainOrApex(candidate: string, apex: string): boolean {
  return candidate === apex || candidate.endsWith(`.${apex}`);
}

async function fetchCrtSh(
  domain: string,
  signal?: AbortSignal
): Promise<{ domains: string[]; cached: boolean }> {
  const cacheKey = `crt:${domain}`;
  const cached = passiveCache.get(cacheKey);
  if (cached) {
    return { domains: cached, cached: true };
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 8000);
  const onAbort = () => controller.abort();
  signal?.addEventListener("abort", onAbort, { once: true });

  try {
    const url = `https://crt.sh/?q=${encodeURIComponent(`%.${domain}`)}&output=json`;
    const resp = await fetch(url, {
      headers: {
        Accept: "application/json",
        "User-Agent": "domain-finder/1.0",
      },
      signal: controller.signal,
    });

    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status}`);
    }

    const data = (await resp.json()) as CrtShEntry[];
    const found = new Set<string>();

    for (const row of data) {
      if (!row.name_value) continue;
      for (const rawLine of row.name_value.split("\n")) {
        const cleaned = rawLine.trim().replace(/^\*\./, "");
        const normalized = normalizeDomain(cleaned);
        if (normalized && isSubdomainOrApex(normalized, domain)) {
          found.add(normalized);
        }
      }
    }

    const list = [...found];
    passiveCache.set(cacheKey, list);
    return { domains: list, cached: false };
  } finally {
    clearTimeout(timeout);
    signal?.removeEventListener("abort", onAbort);
  }
}

async function fetchHackerTarget(
  domain: string,
  signal?: AbortSignal
): Promise<{ domains: string[]; cached: boolean }> {
  const cacheKey = `ht:${domain}`;
  const cached = passiveCache.get(cacheKey);
  if (cached) {
    return { domains: cached, cached: true };
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 6000);
  const onAbort = () => controller.abort();
  signal?.addEventListener("abort", onAbort, { once: true });

  try {
    const url = `https://api.hackertarget.com/hostsearch/?q=${encodeURIComponent(domain)}`;
    const resp = await fetch(url, {
      headers: { "User-Agent": "domain-finder/1.0" },
      signal: controller.signal,
    });

    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status}`);
    }

    const text = await resp.text();
    if (
      text.startsWith("error") ||
      text.includes("API count exceeded") ||
      text.includes("No DNS A records found")
    ) {
      throw new Error(text.trim().slice(0, 80));
    }

    const found = new Set<string>();
    for (const line of text.split(/\r?\n/)) {
      const host = line.split(",")[0]?.trim();
      if (!host) continue;
      const normalized = normalizeDomain(host);
      if (normalized && isSubdomainOrApex(normalized, domain)) {
        found.add(normalized);
      }
    }

    const list = [...found];
    passiveCache.set(cacheKey, list);
    return { domains: list, cached: false };
  } finally {
    clearTimeout(timeout);
    signal?.removeEventListener("abort", onAbort);
  }
}

/**
 * Discover candidate subdomains using free passive sources (crt.sh + HackerTarget)
 * plus optional built-in common subdomain dictionary.
 * Priority order when capping: apex -> CT logs -> HackerTarget -> dictionary.
 */
export async function discoverSubdomains(options: {
  domain: string;
  limit: number;
  includeDict: boolean;
  signal?: AbortSignal;
}): Promise<DiscoveryResult> {
  const { domain, limit, includeDict, signal } = options;

  const [crtRes, htRes] = await Promise.allSettled([
    fetchCrtSh(domain, signal),
    fetchHackerTarget(domain, signal),
  ]);

  const sources: DiscoverySourceStatus[] = [];
  const merged = new Map<string, SubdomainSource>();

  // Always include the apex domain first
  merged.set(domain, "apex");

  if (crtRes.status === "fulfilled") {
    sources.push({
      source: "ct",
      ok: true,
      count: crtRes.value.domains.length,
      cached: crtRes.value.cached,
    });
    for (const sub of crtRes.value.domains) {
      if (!merged.has(sub)) merged.set(sub, "ct");
    }
  } else {
    sources.push({
      source: "ct",
      ok: false,
      count: 0,
      error: crtRes.reason instanceof Error ? crtRes.reason.message : "Failed",
    });
  }

  if (htRes.status === "fulfilled") {
    sources.push({
      source: "hackertarget",
      ok: true,
      count: htRes.value.domains.length,
      cached: htRes.value.cached,
    });
    for (const sub of htRes.value.domains) {
      if (!merged.has(sub)) merged.set(sub, "hackertarget");
    }
  } else {
    sources.push({
      source: "hackertarget",
      ok: false,
      count: 0,
      error: htRes.reason instanceof Error ? htRes.reason.message : "Failed",
    });
  }

  if (includeDict) {
    let addedFromDict = 0;
    for (const prefix of COMMON_SUBDOMAINS) {
      const sub = `${prefix}.${domain}`;
      if (!merged.has(sub)) {
        merged.set(sub, "dictionary");
        addedFromDict++;
      }
    }
    sources.push({
      source: "dictionary",
      ok: true,
      count: addedFromDict,
    });
  }

  const allCandidates: CandidateSubdomain[] = [];
  for (const [sub, source] of merged.entries()) {
    allCandidates.push({ domain: sub, source });
  }

  return {
    candidates: allCandidates.slice(0, limit),
    totalDiscovered: allCandidates.length,
    sources,
  };
}
