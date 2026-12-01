# Domain Finder — Encore.ts 學習與參考範例

這是一個以 **[Encore.ts](https://encore.dev/docs/ts)** 實作的全端參考範例專案，主要作為 **學習與技術研究用途**。專案以「網域 IP 解析與 Subdomain 即時串流探索」為主題，示範如何以 **Turborepo + npm workspaces** 整合 **Encore.ts 後端** 與 **Vite + SolidJS 前端**，並打包成單一 All-in-One 服務。

> **免責聲明**：本專案僅供 Encore.ts 開發架構、DNS 解析與測試方法之學習參考使用，請勿對未經授權的網域進行大規模掃描。

---

## 本範例涵蓋的 Encore.ts 學習重點

- **REST API 端點（`api`）**：`GET /dns/lookup` 同步查詢單一網域的 `A` / `AAAA` / `CNAME` 紀錄、HTTP 存活狀態與所屬雲端商 / CDN。
- **WebSocket 串流端點（`api.streamOut`）**：`WS /dns/scan` 無狀態即時推送 Subdomain 探索進度與結果，並在用戶端斷線時自動透過 `AbortController` 取消剩餘背景任務。
- **All-in-One 靜態資源託管（`api.static`）**：由 Encore 服務直接託管 Vite 建置後的 SolidJS SPA（含 SPA fallback `index.html`），單一伺服器同時提供前端頁面、REST API 與 WebSocket。
- **型別安全 Client 自動生成（`encore gen client`）**：由後端自動產出 TypeScript SDK 至 `packages/api-client`，供前端直接引用，確保前後端型別同步。
- **Property-Based Testing（`fast-check`）**：針對 FQDN 正規化、私有 IP / SSRF 防護、Wildcard DNS 比對、TTL Cache 與雲端商辨識等核心邏輯撰寫屬性測試。

---

## Monorepo 目錄結構

```text
domain-finder/
├── package.json                  # npm workspaces 與 Turborepo 腳本
├── turbo.json                    # Turborepo 建置與快取管線設定
├── apps/
│   ├── backend/                  # Encore.ts 應用程式
│   │   ├── encore.app
│   │   ├── domain-finder/        # 核心 DNS / Subdomain / HTTP 探測 / 雲端商辨識服務
│   │   └── frontend/             # 使用 api.static 託管 SolidJS 靜態檔
│   └── web/                      # Vite + SolidJS 前端 (SPA)
└── packages/
    └── api-client/               # `encore gen client` 自動產出的型別安全 Client
```

---

## 核心功能一覽

1. **免費免 API Key 的 Subdomain 探索**：並行查詢 `crt.sh`（Certificate Transparency Logs）與 `HackerTarget`（支援超時自動降級與記憶體 TTL 快取），搭配內建常用子網域字典。
2. **Wildcard DNS 智慧過濾**：掃描前先偵測 `*.example.com` 對應的 IP，自動排除字典猜測的假陽性，同時保留 CT Logs 發現的子網域並標記 `isWildcard`。
3. **多訊號雲端商 / CDN 辨識**：依序比對 CNAME 後綴、HTTP Response Headers，未命中時以原生 DNS 查詢 Team Cymru ASN 與 PTR（內建 IP 快取去重）。
4. **HTTP 存活探測與 SSRF 防護**：HTTPS 優先、失敗降級 HTTP（`HEAD` 優先、405/501 降級 `GET`），自動攔截私有 / Loopback / Link-Local / CGNAT IP。

---

## 環境需求

- **Node.js** v22+（內建 `fetch`、`node:test` 與 `WebSocket`）
- **Encore CLI**：請參考 [Encore 官方安裝文件](https://encore.dev/docs/ts/install)

---

## 快速開始

### 1. 安裝依賴

```bash
npm install
```

### 2. 本機開發模式

同時啟動 Encore 後端（`http://localhost:4000`）與 SolidJS Vite 開發伺服器（`http://localhost:5173`，已設定 `/dns` 與 WebSocket proxy）：

```bash
npm run dev
```

啟動後可同時造訪：
- 前端介面：<http://localhost:5173>
- Encore 本機開發儀表板（Local Dev Dashboard）：<http://localhost:9400>

### 3. All-in-One 建置與驗證

依序執行 `encore gen client` → Vite 編譯 SolidJS 並同步到 `apps/backend/frontend/dist` → TypeScript 檢查與 `encore check`：

```bash
npm run build
```

建置完成後，直接啟動 Encore 即為包含前端的完整單一服務（<http://localhost:4000>）：

```bash
cd apps/backend
encore run
```

### 4. 執行測試與型別檢查

```bash
# 執行後端 fast-check Property-Based Tests
npm run test

# 執行前後端 TypeScript 型別檢查
npm run typecheck
```

### 5. 打包成單一 Docker Image（選用）

```bash
npm run build
cd apps/backend
encore build docker domain-finder:latest
```
