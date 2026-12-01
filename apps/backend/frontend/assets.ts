import { api } from "encore.dev/api";

/**
 * Serves the Vite-built SolidJS SPA from ./dist as an All-in-One bundle.
 * Fallback to index.html with 200 OK enables client-side SPA routing while
 * letting /dns/* API and WebSocket routes take precedence.
 */
export const assets = api.static({
  expose: true,
  path: "/!path",
  dir: "./dist",
  notFound: "./dist/index.html",
  notFoundStatus: 200,
  headers: {
    "X-Content-Type-Options": "nosniff",
  },
});
