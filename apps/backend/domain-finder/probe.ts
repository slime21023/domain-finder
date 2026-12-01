import type { HttpProbeResult } from "./types.js";

export interface ProbeOutcome {
  http: HttpProbeResult;
  /** Lowercased HTTP response headers captured during liveness probe for CDN/Cloud detection. */
  headers: Record<string, string>;
}

const RELEVANT_HEADERS = [
  "server",
  "via",
  "x-powered-by",
  "cf-ray",
  "cf-cache-status",
  "x-amz-cf-id",
  "x-amz-cf-pop",
  "x-amz-request-id",
  "x-vercel-id",
  "x-vercel-cache",
  "x-nf-request-id",
  "x-served-by",
  "x-fastly-request-id",
  "x-akamai-transformed",
  "akamai-grn",
  "x-azure-ref",
  "x-ms-request-id",
  "x-goog-generation",
  "x-cloud-trace-context",
  "fly-request-id",
  "x-github-request-id",
  "x-render-origin-server",
  "x-sucuri-id",
] as const;

function extractRelevantHeaders(headers: Headers): Record<string, string> {
  const result: Record<string, string> = {};
  for (const name of RELEVANT_HEADERS) {
    const val = headers.get(name);
    if (val) {
      result[name] = val;
    }
  }
  return result;
}

async function singleFetch(
  url: string,
  method: "HEAD" | "GET",
  timeoutMs: number,
  parentSignal?: AbortSignal
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const onAbort = () => controller.abort();
  parentSignal?.addEventListener("abort", onAbort, { once: true });

  try {
    return await fetch(url, {
      method,
      redirect: "follow",
      signal: controller.signal,
      headers: {
        "User-Agent": "domain-finder/1.0 (+http-liveness-check)",
      },
    });
  } finally {
    clearTimeout(timer);
    parentSignal?.removeEventListener("abort", onAbort);
  }
}

async function tryProtocol(
  domain: string,
  protocol: "https" | "http",
  timeoutMs: number,
  signal?: AbortSignal
): Promise<ProbeOutcome> {
  const url = `${protocol}://${domain}/`;
  const startedAt = Date.now();

  let resp = await singleFetch(url, "HEAD", timeoutMs, signal);

  // Some servers reject HEAD with 405 Method Not Allowed or 501 Not Implemented; retry with GET.
  if (resp.status === 405 || resp.status === 501) {
    // Drain/cancel body if any before retrying
    await resp.body?.cancel().catch(() => undefined);
    resp = await singleFetch(url, "GET", timeoutMs, signal);
  }

  // Cancel body immediately since we only need status, finalUrl, and headers
  await resp.body?.cancel().catch(() => undefined);

  const latencyMs = Date.now() - startedAt;
  const headers = extractRelevantHeaders(resp.headers);

  return {
    http: {
      alive: true,
      protocol,
      statusCode: resp.status,
      finalUrl: resp.url || url,
      latencyMs,
      serverHeader: headers["server"],
    },
    headers,
  };
}

/**
 * Lightweight HTTP liveness probe:
 * - Skips if disabled, no IP, or any resolved IP is private/internal (SSRF protection).
 * - Tries HTTPS first; falls back to HTTP only on connection/TLS error.
 * - Uses HEAD first and falls back to GET on 405/501.
 */
export async function probeHttp(options: {
  domain: string;
  enabled: boolean;
  hasIp: boolean;
  hasPrivateIp: boolean;
  timeoutMs?: number;
  signal?: AbortSignal;
}): Promise<ProbeOutcome> {
  const { domain, enabled, hasIp, hasPrivateIp, timeoutMs = 4000, signal } = options;

  if (!enabled) {
    return { http: { alive: false, skippedReason: "disabled" }, headers: {} };
  }
  if (!hasIp) {
    return { http: { alive: false, skippedReason: "no_ip" }, headers: {} };
  }
  if (hasPrivateIp) {
    return { http: { alive: false, skippedReason: "private_ip" }, headers: {} };
  }

  let httpsErr: string | undefined;
  try {
    return await tryProtocol(domain, "https", timeoutMs, signal);
  } catch (err) {
    if (signal?.aborted) {
      return { http: { alive: false, error: "Aborted" }, headers: {} };
    }
    httpsErr = err instanceof Error ? err.message : String(err);
  }

  try {
    return await tryProtocol(domain, "http", timeoutMs, signal);
  } catch (err) {
    const httpErr = err instanceof Error ? err.message : String(err);
    return {
      http: {
        alive: false,
        error: httpsErr ? `HTTPS: ${httpsErr}; HTTP: ${httpErr}` : httpErr,
      },
      headers: {},
    };
  }
}
