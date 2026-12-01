import Client, { type domain_finder } from "@repo/api-client";
import { createSignal, For, onCleanup, Show } from "solid-js";

type RowItem = domain_finder.DomainResult & {
  source?: domain_finder.SubdomainSource;
  isWildcard?: boolean;
};

const apiClient = new Client(window.location.origin);

export default function App() {
  const [domain, setDomain] = createSignal("cloudflare.com");
  const [limit, setLimit] = createSignal(100);
  const [checkHttp, setCheckHttp] = createSignal(true);
  const [includeDict, setIncludeDict] = createSignal(true);

  const [busy, setBusy] = createSignal(false);
  const [error, setError] = createSignal<string | null>(null);
  const [rows, setRows] = createSignal<RowItem[]>([]);
  const [wildcardIps, setWildcardIps] = createSignal<string[]>([]);
  const [discovery, setDiscovery] = createSignal<domain_finder.DiscoveryDonePayload | null>(null);
  const [summary, setSummary] = createSignal<domain_finder.ScanCompletedPayload | null>(null);

  let activeStream: { close: () => void } | null = null;

  const stopScan = () => {
    activeStream?.close();
    activeStream = null;
    setBusy(false);
  };

  onCleanup(stopScan);

  const resetState = () => {
    setError(null);
    setRows([]);
    setWildcardIps([]);
    setDiscovery(null);
    setSummary(null);
  };

  const handleLookup = async (e: Event) => {
    e.preventDefault();
    stopScan();
    resetState();
    setBusy(true);

    try {
      const res = await apiClient.domain_finder.lookup({
        domain: domain().trim(),
        checkHttp: checkHttp(),
      });
      setRows([res]);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleScan = async () => {
    stopScan();
    resetState();
    setBusy(true);

    try {
      const stream = await apiClient.domain_finder.scan({
        domain: domain().trim(),
        limit: limit(),
        checkHttp: checkHttp(),
        includeDict: includeDict(),
      });
      activeStream = stream;

      for await (const event of stream) {
        if (event.type === "wildcard_detected" && event.wildcard) {
          setWildcardIps(event.wildcard.ips);
        } else if (event.type === "discovery_done" && event.discovery) {
          setDiscovery(event.discovery);
        } else if (event.type === "result" && event.result) {
          const item = event.result;
          setRows((prev) => [...prev, item]);
        } else if (event.type === "completed" && event.completed) {
          setSummary(event.completed);
        } else if (event.type === "error" && event.error) {
          setError(event.error);
        }
      }
    } catch (err) {
      if (activeStream !== null) {
        setError(err instanceof Error ? err.message : String(err));
      }
    } finally {
      activeStream = null;
      setBusy(false);
    }
  };

  return (
    <main class="app">
      <header>
        <h1>Domain Finder</h1>
        <p>DNS 解析、Subdomain 即時串流探索、雲端商 / CDN 辨識與 HTTP 存活檢查</p>
      </header>

      <form class="controls" onSubmit={handleLookup}>
        <input
          type="text"
          aria-label="目標網域"
          placeholder="example.com"
          value={domain()}
          onInput={(e) => setDomain(e.currentTarget.value)}
          required
        />

        <label class="checkbox">
          上限
          <input
            type="number"
            min={1}
            max={500}
            value={limit()}
            onInput={(e) => setLimit(Number(e.currentTarget.value) || 100)}
          />
        </label>

        <label class="checkbox">
          <input
            type="checkbox"
            checked={checkHttp()}
            onChange={(e) => setCheckHttp(e.currentTarget.checked)}
          />
          HTTP 存活
        </label>

        <label class="checkbox">
          <input
            type="checkbox"
            checked={includeDict()}
            onChange={(e) => setIncludeDict(e.currentTarget.checked)}
          />
          常用字典
        </label>

        <button class="btn secondary" type="submit" disabled={busy()}>
          單筆查詢
        </button>

        <button
          class="btn"
          type="button"
          onClick={handleScan}
          disabled={busy()}
        >
          Subdomain 掃描
        </button>

        <Show when={busy()}>
          <button class="btn danger" type="button" onClick={stopScan}>
            停止
          </button>
        </Show>
      </form>

      <Show when={error()}>
        <div class="error-banner" role="alert">
          {error()}
        </div>
      </Show>

      <div class="status-bar" aria-live="polite">
        <Show when={busy()}>
          <span class="pill">掃描中... 已發現 {rows().length} 筆</span>
        </Show>

        <Show when={wildcardIps().length > 0}>
          <span class="pill warn">
            Wildcard DNS: {wildcardIps().join(", ")}
          </span>
        </Show>

        <Show when={discovery()}>
          {(d) => (
            <span class="pill">
              候選 {d().cappedTo} / {d().totalCandidates}
            </span>
          )}
        </Show>

        <Show when={summary()}>
          {(s) => (
            <span class="pill ok">
              完成：{s().foundCount} 筆有效 / {s().aliveHttpCount} 筆 HTTP 存活（
              {(s().durationMs / 1000).toFixed(1)}s）
            </span>
          )}
        </Show>
      </div>

      <Show when={rows().length > 0}>
        <div
          tabIndex={0}
          role="region"
          aria-labelledby="results-table-caption"
          class="table-wrapper"
        >
          <table>
            <caption id="results-table-caption">
              查詢結果（共 {rows().length} 筆）
            </caption>
            <thead>
              <tr>
                <th scope="col">Domain</th>
                <th scope="col">IPs (IPv4 / IPv6)</th>
                <th scope="col">CNAME</th>
                <th scope="col">Cloud / CDN</th>
                <th scope="col">HTTP</th>
              </tr>
            </thead>
            <tbody>
              <For each={rows()}>
                {(row) => (
                  <tr>
                    <th scope="row" class="mono">
                      <div>{row.domain}</div>
                      <Show when={row.source}>
                        <span class="pill">{row.source}</span>
                      </Show>{" "}
                      <Show when={row.isWildcard}>
                        <span class="pill warn">wildcard</span>
                      </Show>
                    </th>
                    <td class="mono">
                      <For each={row.ipv4}>{(ip) => <div>{ip}</div>}</For>
                      <For each={row.ipv6}>
                        {(ip) => <div class="muted">{ip}</div>}
                      </For>
                      <Show when={row.ipv4.length === 0 && row.ipv6.length === 0}>
                        <span class="muted">—</span>
                      </Show>
                    </td>
                    <td class="mono">
                      <Show
                        when={row.cname.length > 0}
                        fallback={<span class="muted">—</span>}
                      >
                        <For each={row.cname}>{(c) => <div>{c}</div>}</For>
                      </Show>
                    </td>
                    <td>
                      <Show
                        when={row.provider.name}
                        fallback={<span class="muted">Unknown</span>}
                      >
                        <div>
                          <strong>{row.provider.name}</strong>{" "}
                          <span class="pill">{row.provider.category}</span>
                        </div>
                        <Show when={row.provider.asn}>
                          {(asn) => (
                            <div class="muted">
                              AS{asn().number} · {asn().org}
                            </div>
                          )}
                        </Show>
                      </Show>
                    </td>
                    <td>
                      <Show
                        when={row.http.alive}
                        fallback={
                          <span class="pill err">
                            {row.http.skippedReason ?? "offline"}
                          </span>
                        }
                      >
                        <span class="pill ok">
                          {row.http.protocol?.toUpperCase()} {row.http.statusCode}
                        </span>
                        <Show when={row.http.latencyMs !== undefined}>
                          <div class="muted">{row.http.latencyMs} ms</div>
                        </Show>
                      </Show>
                    </td>
                  </tr>
                )}
              </For>
            </tbody>
          </table>
        </div>
      </Show>
    </main>
  );
}
