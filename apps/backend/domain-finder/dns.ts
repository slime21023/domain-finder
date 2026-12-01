import { Resolver } from "node:dns/promises";
import { randomBytes } from "node:crypto";
import { isIPv4, isIPv6 } from "node:net";

const FQDN_REGEX =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

export interface DnsRecords {
  ipv4: string[];
  ipv6: string[];
  cname: string[];
  hasPrivateIp: boolean;
}

/**
 * Normalize and validate an FQDN. Returns null if invalid, localhost, or an IP literal.
 */
export function normalizeDomain(input: string): string | null {
  const cleaned = input.trim().toLowerCase().replace(/\.+$/, "");
  if (!cleaned || cleaned === "localhost" || cleaned.endsWith(".localhost")) {
    return null;
  }
  if (isIPv4(cleaned) || isIPv6(cleaned)) {
    return null;
  }
  if (!FQDN_REGEX.test(cleaned)) {
    return null;
  }
  return cleaned;
}

/**
 * Returns true if an IPv4 or IPv6 address is private, loopback, link-local, CGNAT, or reserved.
 * Used to block SSRF during HTTP liveness probes.
 */
export function isPrivateIp(ip: string): boolean {
  const normalized = ip.trim().toLowerCase();

  if (isIPv4(normalized)) {
    return isPrivateIPv4(normalized);
  }

  if (isIPv6(normalized)) {
    // Handle IPv4-mapped IPv6 addresses like ::ffff:127.0.0.1
    if (normalized.startsWith("::ffff:")) {
      const mapped = normalized.slice(7);
      if (isIPv4(mapped)) {
        return isPrivateIPv4(mapped);
      }
    }

    if (normalized === "::" || normalized === "::1") {
      return true;
    }

    // Unique local addresses fc00::/7 (fc.. or fd..)
    if (normalized.startsWith("fc") || normalized.startsWith("fd")) {
      return true;
    }

    // Link-local fe80::/10 (fe8., fe9., fea., feb.)
    if (/^fe[89ab]/i.test(normalized)) {
      return true;
    }

    // Multicast ff00::/8
    if (normalized.startsWith("ff")) {
      return true;
    }

    return false;
  }

  // Treat unparseable IP as unsafe
  return true;
}

function isPrivateIPv4(ip: string): boolean {
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;

  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (CGNAT)
  if (a === 127) return true; // 127.0.0.0/8 (loopback)
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 (link-local / cloud metadata)
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 0 && parts[2] === 0) return true; // 192.0.0.0/24
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 (benchmarking)
  if (a >= 224) return true; // Multicast & reserved

  return false;
}

export function createDnsResolver(servers: string[] = ["1.1.1.1", "8.8.8.8"]): Resolver {
  const resolver = new Resolver({ timeout: 3000, tries: 2 });
  resolver.setServers(servers);
  return resolver;
}

const defaultResolver = createDnsResolver();

async function withTimeout<T>(promise: Promise<T>, timeoutMs: number): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error("DNS_TIMEOUT")), timeoutMs);
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

/**
 * Resolve A, AAAA, and CNAME records for a domain in parallel.
 */
export async function resolveDomain(
  domain: string,
  resolver: Resolver = defaultResolver,
  timeoutMs = 3500
): Promise<DnsRecords> {
  const [v4Res, v6Res, cnameRes] = await Promise.allSettled([
    withTimeout(resolver.resolve4(domain), timeoutMs),
    withTimeout(resolver.resolve6(domain), timeoutMs),
    withTimeout(resolver.resolveCname(domain), timeoutMs),
  ]);

  const ipv4 = v4Res.status === "fulfilled" ? [...new Set(v4Res.value)].sort() : [];
  const ipv6 = v6Res.status === "fulfilled" ? [...new Set(v6Res.value)].sort() : [];
  const cname =
    cnameRes.status === "fulfilled"
      ? [...new Set(cnameRes.value.map((c) => c.toLowerCase().replace(/\.+$/, "")))]
      : [];

  const allIps = [...ipv4, ...ipv6];
  const hasPrivateIp = allIps.some((ip) => isPrivateIp(ip));

  return { ipv4, ipv6, cname, hasPrivateIp };
}

/**
 * Detect wildcard DNS (*.domain) by resolving two random nonexistent subdomains.
 * Returns the set of wildcard IPs if both resolve (or either resolves with IPs).
 */
export async function detectWildcard(
  domain: string,
  resolver: Resolver = defaultResolver
): Promise<Set<string>> {
  const probe1 = `_df-wc-${randomBytes(6).toString("hex")}.${domain}`;
  const probe2 = `_df-wc-${randomBytes(6).toString("hex")}.${domain}`;

  const [r1, r2] = await Promise.all([
    resolveDomain(probe1, resolver, 2500),
    resolveDomain(probe2, resolver, 2500),
  ]);

  const wildcardIps = new Set<string>();
  for (const ip of [...r1.ipv4, ...r1.ipv6, ...r2.ipv4, ...r2.ipv6]) {
    wildcardIps.add(ip);
  }
  return wildcardIps;
}

/**
 * Returns true if the resolved IPs are non-empty and all of them belong to the wildcard IP set.
 */
export function matchesWildcardIps(records: DnsRecords, wildcardIps: Set<string>): boolean {
  if (wildcardIps.size === 0) return false;
  const ips = [...records.ipv4, ...records.ipv6];
  if (ips.length === 0) return false;
  return ips.every((ip) => wildcardIps.has(ip));
}

export async function reverseDns(
  ip: string,
  resolver: Resolver = defaultResolver,
  timeoutMs = 2000
): Promise<string | undefined> {
  try {
    const hosts = await withTimeout(resolver.reverse(ip), timeoutMs);
    return hosts[0]?.toLowerCase().replace(/\.+$/, "");
  } catch {
    return undefined;
  }
}

export async function resolveTxt(
  name: string,
  resolver: Resolver = defaultResolver,
  timeoutMs = 2500
): Promise<string[]> {
  try {
    const records = await withTimeout(resolver.resolveTxt(name), timeoutMs);
    return records.map((chunks) => chunks.join(""));
  } catch {
    return [];
  }
}
