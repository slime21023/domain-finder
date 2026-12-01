import { api, APIError, type Query } from "encore.dev/api";
import { discoverSubdomains } from "./discovery.js";
import {
  detectWildcard,
  matchesWildcardIps,
  normalizeDomain,
  resolveDomain,
} from "./dns.js";
import { probeHttp } from "./probe.js";
import { detectProvider } from "./provider.js";
import type { DomainResult, ScanEvent, SubdomainScanResult } from "./types.js";

const DEFAULT_SCAN_LIMIT = 300;
const MAX_SCAN_LIMIT = 500;
const SCAN_CONCURRENCY = 20;

export interface LookupParams {
  domain: Query<string>;
  checkHttp?: Query<boolean>;
}

export interface ScanHandshake {
  domain: Query<string>;
  limit?: Query<number>;
  checkHttp?: Query<boolean>;
  includeDict?: Query<boolean>;
}

async function inspectSingleDomain(
  domain: string,
  checkHttp: boolean,
  signal?: AbortSignal
): Promise<DomainResult | null> {
  const dns = await resolveDomain(domain);
  const hasIp = dns.ipv4.length > 0 || dns.ipv6.length > 0;
  if (!hasIp && dns.cname.length === 0) {
    return null;
  }

  const probe = await probeHttp({
    domain,
    enabled: checkHttp,
    hasIp,
    hasPrivateIp: dns.hasPrivateIp,
    signal,
  });

  const provider = await detectProvider({
    cname: dns.cname,
    headers: probe.headers,
    ipv4: dns.ipv4,
    ipv6: dns.ipv6,
  });

  return {
    domain,
    ipv4: dns.ipv4,
    ipv6: dns.ipv6,
    cname: dns.cname,
    hasPrivateIp: dns.hasPrivateIp,
    provider,
    http: probe.http,
    resolvedAt: new Date().toISOString(),
  };
}

/**
 * Synchronous single-domain lookup:
 * Resolves A/AAAA/CNAME, checks HTTP liveness (with SSRF protection), and identifies Cloud/CDN provider.
 */
export const lookup = api(
  { expose: true, method: "GET", path: "/dns/lookup" },
  async (params: LookupParams): Promise<DomainResult> => {
    const domain = normalizeDomain(params.domain);
    if (!domain) {
      throw APIError.invalidArgument(
        "Invalid domain name. Provide a valid public FQDN (e.g. example.com)."
      );
    }

    const checkHttp = params.checkHttp ?? true;
    const result = await inspectSingleDomain(domain, checkHttp);
    if (result) {
      return result;
    }

    return {
      domain,
      ipv4: [],
      ipv6: [],
      cname: [],
      hasPrivateIp: false,
      provider: {
        name: null,
        category: "unknown",
        confidence: "low",
        signals: [],
      },
      http: {
        alive: false,
        skippedReason: checkHttp ? "no_ip" : "disabled",
      },
      resolvedAt: new Date().toISOString(),
    };
  }
);

/**
 * Stateless WebSocket streaming subdomain scanner:
 * Discovers subdomains via crt.sh + HackerTarget + common dictionary,
 * filters wildcard DNS false positives, and streams enriched results in real time.
 */
export const scan = api.streamOut<ScanHandshake, ScanEvent>(
  { expose: true, path: "/dns/scan" },
  async (handshake, stream) => {
    const domain = normalizeDomain(handshake.domain);
    if (!domain) {
      throw APIError.invalidArgument(
        "Invalid domain name. Provide a valid public FQDN (e.g. example.com)."
      );
    }

    const rawLimit = handshake.limit ?? DEFAULT_SCAN_LIMIT;
    const limit = Math.max(1, Math.min(MAX_SCAN_LIMIT, Math.floor(rawLimit)));
    const checkHttp = handshake.checkHttp ?? true;
    const includeDict = handshake.includeDict ?? true;

    const startedAt = Date.now();
    const abortController = new AbortController();
    const { signal } = abortController;

    const safeSend = async (event: ScanEvent): Promise<boolean> => {
      if (signal.aborted) return false;
      try {
        await stream.send(event);
        return true;
      } catch {
        abortController.abort();
        return false;
      }
    };

    try {
      const okStart = await safeSend({
        type: "started",
        started: { domain, limit, checkHttp, includeDict },
      });
      if (!okStart) return;

      // Run wildcard detection and subdomain discovery in parallel
      const [wildcardIps, discovery] = await Promise.all([
        detectWildcard(domain),
        discoverSubdomains({ domain, limit, includeDict, signal }),
      ]);

      if (signal.aborted) return;

      if (wildcardIps.size > 0) {
        const okWc = await safeSend({
          type: "wildcard_detected",
          wildcard: { ips: [...wildcardIps].sort() },
        });
        if (!okWc) return;
      }

      const okDisc = await safeSend({
        type: "discovery_done",
        discovery: {
          totalCandidates: discovery.totalDiscovered,
          cappedTo: discovery.candidates.length,
          sources: discovery.sources,
        },
      });
      if (!okDisc) return;

      let totalChecked = 0;
      let foundCount = 0;
      let aliveHttpCount = 0;
      let filteredWildcardCount = 0;
      let nextIndex = 0;

      const worker = async (): Promise<void> => {
        while (!signal.aborted) {
          const idx = nextIndex++;
          if (idx >= discovery.candidates.length) break;

          const candidate = discovery.candidates[idx];
          totalChecked++;

          const dns = await resolveDomain(candidate.domain);
          if (signal.aborted) break;

          const hasIp = dns.ipv4.length > 0 || dns.ipv6.length > 0;
          if (!hasIp && dns.cname.length === 0) {
            continue;
          }

          const isWildcard = matchesWildcardIps(dns, wildcardIps);
          // Smart wildcard filtering: drop dictionary guesses that only hit the wildcard IPs,
          // while keeping passive-discovered subdomains tagged with isWildcard: true.
          if (isWildcard && candidate.source === "dictionary") {
            filteredWildcardCount++;
            continue;
          }

          const probe = await probeHttp({
            domain: candidate.domain,
            enabled: checkHttp,
            hasIp,
            hasPrivateIp: dns.hasPrivateIp,
            signal,
          });
          if (signal.aborted) break;

          const provider = await detectProvider({
            cname: dns.cname,
            headers: probe.headers,
            ipv4: dns.ipv4,
            ipv6: dns.ipv6,
          });
          if (signal.aborted) break;

          const item: SubdomainScanResult = {
            domain: candidate.domain,
            source: candidate.source,
            isWildcard,
            ipv4: dns.ipv4,
            ipv6: dns.ipv6,
            cname: dns.cname,
            hasPrivateIp: dns.hasPrivateIp,
            provider,
            http: probe.http,
            resolvedAt: new Date().toISOString(),
          };

          foundCount++;
          if (probe.http.alive) {
            aliveHttpCount++;
          }

          const sent = await safeSend({ type: "result", result: item });
          if (!sent) break;
        }
      };

      const workerCount = Math.min(SCAN_CONCURRENCY, discovery.candidates.length);
      await Promise.all(Array.from({ length: workerCount }, () => worker()));

      await safeSend({
        type: "completed",
        completed: {
          domain,
          totalChecked,
          foundCount,
          aliveHttpCount,
          filteredWildcardCount,
          aborted: signal.aborted,
          durationMs: Date.now() - startedAt,
        },
      });
    } catch (err) {
      await safeSend({
        type: "error",
        error: err instanceof Error ? err.message : String(err),
      });
    } finally {
      await stream.close().catch(() => undefined);
    }
  }
);
