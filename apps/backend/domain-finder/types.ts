export type SubdomainSource = "apex" | "ct" | "hackertarget" | "dictionary";

export type ProviderCategory = "cdn" | "cloud" | "hosting" | "unknown";

export type ProviderConfidence = "high" | "medium" | "low";

export interface AsnInfo {
  number: number;
  org: string;
}

export interface ProviderInfo {
  name: string | null;
  category: ProviderCategory;
  confidence: ProviderConfidence;
  asn?: AsnInfo;
  ptr?: string;
  signals: string[];
}

export interface HttpProbeResult {
  alive: boolean;
  protocol?: "https" | "http";
  statusCode?: number;
  finalUrl?: string;
  latencyMs?: number;
  serverHeader?: string;
  skippedReason?: "private_ip" | "disabled" | "no_ip";
  error?: string;
}

export interface DomainResult {
  domain: string;
  ipv4: string[];
  ipv6: string[];
  cname: string[];
  hasPrivateIp: boolean;
  provider: ProviderInfo;
  http: HttpProbeResult;
  resolvedAt: string;
}

export interface SubdomainScanResult extends DomainResult {
  source: SubdomainSource;
  isWildcard: boolean;
}

export interface DiscoverySourceStatus {
  source: "ct" | "hackertarget" | "dictionary";
  ok: boolean;
  count: number;
  cached?: boolean;
  error?: string;
}

export interface ScanStartedPayload {
  domain: string;
  limit: number;
  checkHttp: boolean;
  includeDict: boolean;
}

export interface WildcardDetectedPayload {
  ips: string[];
}

export interface DiscoveryDonePayload {
  totalCandidates: number;
  cappedTo: number;
  sources: DiscoverySourceStatus[];
}

export interface ScanCompletedPayload {
  domain: string;
  totalChecked: number;
  foundCount: number;
  aliveHttpCount: number;
  filteredWildcardCount: number;
  aborted: boolean;
  durationMs: number;
}

export interface ScanEvent {
  type:
    | "started"
    | "wildcard_detected"
    | "discovery_done"
    | "result"
    | "completed"
    | "error";
  started?: ScanStartedPayload;
  wildcard?: WildcardDetectedPayload;
  discovery?: DiscoveryDonePayload;
  result?: SubdomainScanResult;
  completed?: ScanCompletedPayload;
  error?: string;
}
