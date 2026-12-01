import assert from "node:assert/strict";
import { isIP } from "node:net";
import { describe, it } from "node:test";
import fc from "fast-check";
import { TtlCache } from "./cache.js";
import { isPrivateIp, matchesWildcardIps, normalizeDomain } from "./dns.js";
import { probeHttp } from "./probe.js";
import { detectProvider } from "./provider.js";

// --- Arbitraries ---

const labelCharArb = fc.constantFrom(
  ..."abcdefghijklmnopqrstuvwxyz0123456789".split("")
);

const dnsLabelArb = fc
  .tuple(
    labelCharArb,
    fc.array(fc.constantFrom(..."abcdefghijklmnopqrstuvwxyz0123456789-".split("")), {
      minLength: 0,
      maxLength: 10,
    }),
    labelCharArb
  )
  .map(([first, mid, last]) => `${first}${mid.join("")}${last}`);

const tldArb = fc.constantFrom("com", "net", "org", "io", "dev", "app", "tw", "jp", "uk");

const validFqdnArb = fc
  .tuple(fc.array(dnsLabelArb, { minLength: 1, maxLength: 3 }), tldArb)
  .map(([labels, tld]) => `${labels.join(".")}.${tld}`)
  .filter((d) => d.length <= 253);

const octetArb = fc.integer({ min: 0, max: 255 });

const ipv4Arb = fc
  .tuple(octetArb, octetArb, octetArb, octetArb)
  .map(([a, b, c, d]) => `${a}.${b}.${c}.${d}`);

// --- Property-Based Tests ---

describe("normalizeDomain (property-based)", () => {
  it("is idempotent and canonical for any arbitrary string input", () => {
    fc.assert(
      fc.property(fc.string(), (raw) => {
        const result = normalizeDomain(raw);
        if (result === null) return;

        // Idempotence
        assert.equal(normalizeDomain(result), result);
        // Canonical invariants
        assert.equal(result, result.toLowerCase());
        assert.equal(result, result.trim());
        assert.ok(!result.endsWith("."));
        assert.ok(result.length >= 1 && result.length <= 253);
        assert.notEqual(result, "localhost");
        assert.ok(!result.endsWith(".localhost"));
        assert.equal(isIP(result), 0);
      })
    );
  });

  it("is invariant to surrounding whitespace, letter casing, and trailing dots", () => {
    fc.assert(
      fc.property(
        validFqdnArb,
        fc.stringOf(fc.constantFrom(" ", "\t"), { maxLength: 3 }),
        fc.stringOf(fc.constantFrom(" ", "\t"), { maxLength: 3 }),
        fc.stringOf(fc.constant("."), { maxLength: 3 }),
        fc.boolean(),
        (domain, leadWs, trailWs, dots, toUpper) => {
          const mutated = `${leadWs}${toUpper ? domain.toUpperCase() : domain}${dots}${trailWs}`;
          assert.equal(normalizeDomain(mutated), domain.toLowerCase());
        }
      )
    );
  });

  it("always rejects IPv4 literals and localhost subdomains", () => {
    fc.assert(
      fc.property(ipv4Arb, (ip) => {
        assert.equal(normalizeDomain(ip), null);
      })
    );

    fc.assert(
      fc.property(dnsLabelArb, (label) => {
        assert.equal(normalizeDomain(`${label}.localhost`), null);
      })
    );
  });
});

describe("isPrivateIp (property-based)", () => {
  it("always classifies RFC1918, loopback, link-local, and CGNAT IPv4 ranges as private", () => {
    const privateRangesArb = fc.oneof(
      fc.tuple(fc.constant(10), octetArb, octetArb, octetArb),
      fc.tuple(fc.constant(127), octetArb, octetArb, octetArb),
      fc.tuple(fc.constant(172), fc.integer({ min: 16, max: 31 }), octetArb, octetArb),
      fc.tuple(fc.constant(192), fc.constant(168), octetArb, octetArb),
      fc.tuple(fc.constant(169), fc.constant(254), octetArb, octetArb),
      fc.tuple(fc.constant(100), fc.integer({ min: 64, max: 127 }), octetArb, octetArb)
    );

    fc.assert(
      fc.property(privateRangesArb, ([a, b, c, d]) => {
        assert.equal(isPrivateIp(`${a}.${b}.${c}.${d}`), true);
      })
    );
  });

  it("classifies public 172.x ranges outside 172.16-31 as public", () => {
    const nonPrivate172Arb = fc.tuple(
      fc.constant(172),
      fc.oneof(fc.integer({ min: 0, max: 15 }), fc.integer({ min: 32, max: 255 })),
      octetArb,
      octetArb
    );

    fc.assert(
      fc.property(nonPrivate172Arb, ([a, b, c, d]) => {
        assert.equal(isPrivateIp(`${a}.${b}.${c}.${d}`), false);
      })
    );
  });

  it("treats IPv4-mapped IPv6 addresses identically to their underlying IPv4", () => {
    fc.assert(
      fc.property(ipv4Arb, (ip) => {
        assert.equal(isPrivateIp(`::ffff:${ip}`), isPrivateIp(ip));
      })
    );
  });

  it("fails closed (returns true) for non-IP strings", () => {
    fc.assert(
      fc.property(
        fc.string().filter((s) => isIP(s.trim()) === 0),
        (notAnIp) => {
          assert.equal(isPrivateIp(notAnIp), true);
        }
      )
    );
  });
});

describe("matchesWildcardIps (property-based)", () => {
  it("returns true iff wildcard set is non-empty, resolved IPs are non-empty, and all IPs are in wildcard set", () => {
    fc.assert(
      fc.property(
        fc.array(ipv4Arb, { maxLength: 6 }),
        fc.array(ipv4Arb, { maxLength: 6 }),
        (resolvedV4, wildcardList) => {
          const wc = new Set(wildcardList);
          const expected =
            wc.size > 0 &&
            resolvedV4.length > 0 &&
            resolvedV4.every((ip) => wc.has(ip));

          const actual = matchesWildcardIps(
            { ipv4: resolvedV4, ipv6: [], cname: [], hasPrivateIp: false },
            wc
          );
          assert.equal(actual, expected);
        }
      )
    );
  });
});

describe("TtlCache (property-based)", () => {
  it("never exceeds maxEntries and always returns freshly inserted values", () => {
    type Op =
      | { kind: "set"; key: string; value: number }
      | { kind: "get"; key: string }
      | { kind: "clear" };

    const keyArb = fc.constantFrom("k1", "k2", "k3", "k4", "k5", "k6");
    const opArb: fc.Arbitrary<Op> = fc.oneof(
      fc.record({ kind: fc.constant("set" as const), key: keyArb, value: fc.integer() }),
      fc.record({ kind: fc.constant("get" as const), key: keyArb }),
      fc.record({ kind: fc.constant("clear" as const) })
    );

    fc.assert(
      fc.property(
        fc.integer({ min: 1, max: 5 }),
        fc.array(opArb, { maxLength: 40 }),
        (maxEntries, ops) => {
          const cache = new TtlCache<number>({ maxEntries, defaultTtlMs: 60_000 });
          for (const op of ops) {
            if (op.kind === "set") {
              cache.set(op.key, op.value);
              assert.equal(cache.get(op.key), op.value);
            } else if (op.kind === "get") {
              cache.get(op.key);
            } else {
              cache.clear();
              assert.equal(cache.size, 0);
            }
            assert.ok(cache.size <= maxEntries);
          }
        }
      )
    );
  });

  it("expires entries with non-positive TTL immediately", () => {
    fc.assert(
      fc.property(fc.string({ minLength: 1 }), fc.integer(), (key, value) => {
        const cache = new TtlCache<number>({ maxEntries: 10, defaultTtlMs: 60_000 });
        cache.set(key, value, -1);
        assert.equal(cache.get(key), undefined);
      })
    );
  });
});

describe("probeHttp SSRF protection (property-based)", () => {
  it("always skips HTTP probing without network I/O when hasPrivateIp is true", async () => {
    await fc.assert(
      fc.asyncProperty(validFqdnArb, async (domain) => {
        const res = await probeHttp({
          domain,
          enabled: true,
          hasIp: true,
          hasPrivateIp: true,
        });
        assert.equal(res.http.alive, false);
        assert.equal(res.http.skippedReason, "private_ip");
        assert.deepEqual(res.headers, {});
      }),
      { numRuns: 30 }
    );
  });
});

describe("detectProvider (property-based)", () => {
  it("identifies known CNAME providers with high confidence for any subdomain prefix", async () => {
    const knownCnames = fc.constantFrom(
      { suffix: "cloudfront.net", name: "AWS CloudFront", category: "cdn" as const },
      { suffix: "vercel-dns.com", name: "Vercel", category: "cloud" as const },
      { suffix: "cdn.cloudflare.net", name: "Cloudflare", category: "cdn" as const },
      { suffix: "fastly.net", name: "Fastly", category: "cdn" as const },
      { suffix: "github.io", name: "GitHub Pages", category: "hosting" as const }
    );

    await fc.assert(
      fc.asyncProperty(dnsLabelArb, knownCnames, async (prefix, target) => {
        const cname = `${prefix}.${target.suffix}`;
        const info = await detectProvider({
          cname: [cname],
          headers: {},
          ipv4: [],
          ipv6: [],
        });
        assert.equal(info.name, target.name);
        assert.equal(info.category, target.category);
        assert.equal(info.confidence, "high");
        assert.ok(info.signals.some((s) => s === `cname:${cname}`));
      }),
      { numRuns: 40 }
    );
  });

  it("identifies known header signatures with high confidence for arbitrary non-empty header values", async () => {
    const headerCases = fc.constantFrom(
      { header: "cf-ray", name: "Cloudflare", category: "cdn" as const },
      { header: "x-vercel-id", name: "Vercel", category: "cloud" as const },
      { header: "x-amz-cf-id", name: "AWS CloudFront", category: "cdn" as const },
      { header: "x-nf-request-id", name: "Netlify", category: "cloud" as const }
    );

    await fc.assert(
      fc.asyncProperty(
        headerCases,
        fc.string({ minLength: 1, maxLength: 32 }),
        async (spec, val) => {
          const info = await detectProvider({
            cname: [],
            headers: { [spec.header]: val },
            ipv4: [],
            ipv6: [],
          });
          assert.equal(info.name, spec.name);
          assert.equal(info.category, spec.category);
          assert.equal(info.confidence, "high");
          assert.ok(info.signals.some((s) => s.startsWith(`header:${spec.header}=`)));
        }
      ),
      { numRuns: 40 }
    );
  });
});
