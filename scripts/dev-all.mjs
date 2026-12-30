/**
 * Multi-origin static CORS dev server (`npm run dev`).
 *
 * Serves all three origins simultaneously mirroring Cloudflare Pages `_headers`:
 *   - sites/consumerrights  -> port 8101 (http://127.0.0.1:8101)
 *   - sites/warrantyportal  -> port 8102 (http://localhost:8102)
 *   - sites/fixit-repair    -> port 8103 (http://[::1]:8103)
 */

import { once } from "node:events";
import { readFile, realpath, stat } from "node:fs/promises";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

const REPO_ROOT = path.resolve(import.meta.dirname, "..");

export const ORIGIN_CONFIGS = [
  {
    id: "consumerrights",
    folder: path.join(REPO_ROOT, "sites", "consumerrights"),
    port: 8101,
    displayUrl: "http://127.0.0.1:8101",
  },
  {
    id: "warrantyportal",
    folder: path.join(REPO_ROOT, "sites", "warrantyportal"),
    port: 8102,
    displayUrl: "http://localhost:8102",
  },
  {
    id: "fixit-repair",
    folder: path.join(REPO_ROOT, "sites", "fixit-repair"),
    port: 8103,
    displayUrl: "http://[::1]:8103",
  },
];

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".webp": "image/webp",
  ".ico": "image/x-icon",
  ".txt": "text/plain; charset=utf-8",
  ".md": "text/markdown; charset=utf-8",
  ".hocon": "text/plain; charset=utf-8",
};

const WORKER_CSP =
  "default-src 'none'; script-src blob:; connect-src 'none'; worker-src 'none'";

/**
 * Determine whether a URL pathname requires `Access-Control-Allow-Origin: *`
 * matching the Cloudflare Pages `_headers` policy (`/*.json`, `/.well-known/*`, `/bridge/*`).
 *
 * @param {string} pathname
 * @returns {boolean}
 */
export function needsCorsHeader(pathname) {
  return (
    pathname.endsWith(".json") ||
    pathname.startsWith("/.well-known/") ||
    pathname.startsWith("/bridge/")
  );
}

/**
 * Create and start an HTTP static server for a single origin folder.
 *
 * @param {{ id: string, folder: string, port: number, host?: string }} config
 * @returns {Promise<{ id: string, port: number, server: http.Server, close: () => Promise<void> }>}
 */
export async function startOriginServer(config) {
  const root = await realpath(config.folder);

  const server = http.createServer(async (req, res) => {
    const reqUrl = new URL(req.url || "/", "http://localhost");
    let pathname;
    try {
      pathname = decodeURIComponent(reqUrl.pathname);
    } catch {
      res.writeHead(400, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Bad Request");
      return;
    }

    if (pathname === "/") {
      pathname = "/index.html";
    } else if (pathname.endsWith("/")) {
      pathname = `${pathname}index.html`;
    }

    const headers = {
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    };

    if (needsCorsHeader(pathname)) {
      headers["Access-Control-Allow-Origin"] = "*";
      headers["Access-Control-Allow-Methods"] = "GET, HEAD, OPTIONS";
      headers["Access-Control-Allow-Headers"] = "Content-Type";
    }

    if (pathname === "/runtime/sandbox-worker.js") {
      headers["Content-Security-Policy"] = WORKER_CSP;
    }

    if (req.method === "OPTIONS") {
      res.writeHead(204, headers);
      res.end();
      return;
    }

    if (req.method !== "GET" && req.method !== "HEAD") {
      res.writeHead(405, { ...headers, "Content-Type": "text/plain; charset=utf-8" });
      res.end("Method Not Allowed");
      return;
    }

    const candidate = path.resolve(root, `.${pathname}`);
    if (candidate !== root && !candidate.startsWith(`${root}${path.sep}`)) {
      res.writeHead(403, { ...headers, "Content-Type": "text/plain; charset=utf-8" });
      res.end("Forbidden");
      return;
    }

    try {
      const resolved = await realpath(candidate);
      if (resolved !== root && !resolved.startsWith(`${root}${path.sep}`)) {
        res.writeHead(403, { ...headers, "Content-Type": "text/plain; charset=utf-8" });
        res.end("Forbidden");
        return;
      }
      const info = await stat(resolved);
      if (!info.isFile()) {
        res.writeHead(404, { ...headers, "Content-Type": "text/plain; charset=utf-8" });
        res.end("Not Found");
        return;
      }
      const ext = path.extname(resolved).toLowerCase();
      headers["Content-Type"] = MIME_TYPES[ext] || "application/octet-stream";
      const body = await readFile(resolved);
      res.writeHead(200, headers);
      if (req.method === "HEAD") {
        res.end();
      } else {
        res.end(body);
      }
    } catch {
      res.writeHead(404, { ...headers, "Content-Type": "text/plain; charset=utf-8" });
      res.end("Not Found");
    }
  });

  // Bind dual-stack loopback when host is omitted so 127.0.0.1, localhost, and [::1] all connect.
  const listenOptions = config.host
    ? { port: config.port, host: config.host }
    : { port: config.port, host: "::", ipv6Only: false };

  server.listen(listenOptions);
  await once(server, "listening");
  const address = server.address();
  const actualPort = typeof address === "object" && address ? address.port : config.port;

  return {
    id: config.id,
    port: actualPort,
    server,
    close: () =>
      new Promise((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}

/**
 * Boot all three origins simultaneously.
 *
 * @param {Array<{ id: string, folder: string, port: number, host?: string }>} [configs]
 */
export async function startAllServers(configs = ORIGIN_CONFIGS) {
  const handles = [];
  try {
    for (const cfg of configs) {
      handles.push(await startOriginServer(cfg));
    }
    return handles;
  } catch (error) {
    await Promise.allSettled(handles.map((h) => h.close()));
    throw error;
  }
}

const isCli =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isCli) {
  const handles = await startAllServers();
  console.log("Warranty Shield x AgenticFirewall multi-origin dev server running:");
  for (let i = 0; i < handles.length; i += 1) {
    console.log(`  - ${handles[i].id}: ${ORIGIN_CONFIGS[i].displayUrl} (port ${handles[i].port})`);
  }
  console.log("Press Ctrl+C to stop all servers.");

  const shutdown = async () => {
    await Promise.allSettled(handles.map((h) => h.close()));
    process.exit(0);
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}
