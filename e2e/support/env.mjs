// Starts everything the end-to-end tests need and tears it down again:
//  - the real FastAPI backend (uvicorn) unless E2E_API_URL points at a running one
//  - a static server for web/ and one for e2e/fixtures/
//  - a test build of extension/ that talks to the local API
import { spawn } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { extname, join, normalize, resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const ROOT = resolve(fileURLToPath(new URL("../..", import.meta.url)));
export const API_PORT = Number(process.env.E2E_API_PORT || 8000);
export const WEB_PORT = Number(process.env.E2E_WEB_PORT || 8080);
export const FIXTURE_PORT = Number(process.env.E2E_FIXTURE_PORT || 8090);
export const API_URL = (process.env.E2E_API_URL || `http://localhost:${API_PORT}`).replace(/\/$/, "");
// Live mode: E2E_WEB_URL points at the deployed (CloudFront) web app.
export const WEB_URL = (process.env.E2E_WEB_URL || `http://localhost:${WEB_PORT}`).replace(/\/$/, "");
export const FIXTURE_URL = `http://localhost:${FIXTURE_PORT}`;

const TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
};

function staticServer(directory, port) {
  const base = resolve(directory);
  const server = createServer((request, response) => {
    const path = decodeURIComponent(new URL(request.url, "http://x").pathname);
    const file = normalize(join(base, path.endsWith("/") ? `${path}index.html` : path));
    if (!file.startsWith(base)) {
      response.writeHead(403).end();
      return;
    }
    try {
      const body = readFileSync(file);
      response.writeHead(200, { "Content-Type": TYPES[extname(file)] || "application/octet-stream" });
      response.end(body);
    } catch {
      response.writeHead(404).end("not found");
    }
  });
  return new Promise((resolveListen) => server.listen(port, "127.0.0.1", () => resolveListen(server)));
}

async function waitForHealth(url, timeoutMs = 30_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const response = await fetch(`${url}/health`);
      if (response.ok) {
        return;
      }
    } catch {
      // not up yet
    }
    await new Promise((r) => setTimeout(r, 300));
  }
  throw new Error(`Backend did not become healthy at ${url}`);
}

export function buildTestExtension() {
  const directory = mkdtempSync(join(tmpdir(), "cybersentinel-ext-"));
  cpSync(join(ROOT, "extension"), directory, { recursive: true });
  writeFileSync(
    join(directory, "config.js"),
    `"use strict";\nself.CYBERSENTINEL_CONFIG = Object.freeze({\n  apiBaseUrl: ${JSON.stringify(API_URL)},\n  requestTimeoutMs: 30_000,\n  pageTextMaxChars: 50_000,\n});\n`,
  );
  const manifestPath = join(directory, "manifest.json");
  const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
  // Test-only: allow the local API, and the fixture site so scripted tests can
  // inject without a real user click (activeTab is granted by user gestures only).
  // "<all_urls>" lets tests call captureVisibleTab (OCR) without a real user gesture.
  manifest.host_permissions = [`${API_URL}/*`, `${FIXTURE_URL}/*`, "<all_urls>"];
  writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));
  return directory;
}

export async function startEnvironment() {
  const stoppers = [];
  if (!process.env.E2E_API_URL) {
    const python = process.env.PYTHON || "python3";
    const api = spawn(python, ["-m", "uvicorn", "app.main:app", "--port", String(API_PORT)], {
      cwd: join(ROOT, "backend"),
      env: { ...process.env, CYBERSENTINEL_LLM_ENABLED: "false", CYBERSENTINEL_CORS_ORIGINS: WEB_URL },
      stdio: "ignore",
    });
    stoppers.push(() => api.kill("SIGTERM"));
  }
  await waitForHealth(API_URL);
  if (!process.env.E2E_WEB_URL) {
    const web = await staticServer(join(ROOT, "web"), WEB_PORT);
    stoppers.push(() => web.close());
  }
  const fixtures = await staticServer(join(ROOT, "e2e", "fixtures"), FIXTURE_PORT);
  stoppers.push(() => fixtures.close());
  return {
    stop() {
      for (const stop of stoppers.reverse()) {
        stop();
      }
    },
  };
}

export function removeDirectory(directory) {
  rmSync(directory, { recursive: true, force: true });
}
