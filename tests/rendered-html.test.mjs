import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createServer } from "node:net";
import { fileURLToPath } from "node:url";
import { after, before, test } from "node:test";

const root = fileURLToPath(new URL("../", import.meta.url));
let port;
let base;
let server;
let serverOutput = "";

function availablePort() {
  return new Promise((resolve, reject) => {
    const probe = createServer();
    probe.unref();
    probe.once("error", reject);
    probe.listen(0, "127.0.0.1", () => {
      const address = probe.address();
      probe.close(() => resolve(address.port));
    });
  });
}

before(async () => {
  port = await availablePort();
  base = `http://127.0.0.1:${port}`;
  const cli = fileURLToPath(new URL("../node_modules/vite/bin/vite.js", import.meta.url));
  server = spawn(process.execPath, [cli, "preview", "--port", String(port), "--host", "127.0.0.1", "--strictPort"], {
    cwd: root,
    stdio: ["ignore", "pipe", "pipe"],
    windowsHide: true,
  });
  server.stdout.on("data", (data) => { serverOutput += String(data); });
  server.stderr.on("data", (data) => { serverOutput += String(data); });

  for (let attempt = 0; attempt < 300; attempt += 1) {
    if (server.exitCode !== null) throw new Error(`production server exited early\n${serverOutput}`);
    try {
      const response = await fetch(base);
      if (response.ok) return;
    } catch {
      // The server is still starting.
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error(`production server startup timed out\n${serverOutput}`);
});

after(async () => {
  if (!server || server.exitCode !== null) return;
  const exited = new Promise((resolve) => server.once("exit", resolve));
  server.kill();
  await Promise.race([
    exited,
    new Promise((_, reject) => setTimeout(() => reject(new Error("preview server did not stop")), 3_000)),
  ]);
});

async function render(path = "/") {
  return fetch(`${base}${path}`, { headers: { accept: "text/html" } });
}

test("renders the Traceglass investigation workspace", async () => {
  const response = await render();
  assert.equal(response.status, 200);
  assert.match(response.headers.get("content-security-policy") ?? "", /default-src 'self'/);
  assert.equal(response.headers.get("x-content-type-options"), "nosniff");
  assert.equal(response.headers.get("referrer-policy"), "no-referrer");
  assert.match(response.headers.get("permissions-policy") ?? "", /camera=\(\)/);
  assert.equal(response.headers.get("x-frame-options"), "DENY");
  const html = await response.text();
  assert.match(html, /Traceglass/i);
  assert.match(html, /Secure the site you.*re building/i);
  assert.match(html, /Fix and retest/i);
  assert.doesNotMatch(html, /Your site is taking shape|codex-preview/i);
});

test("renders all controlled lab scenarios", async () => {
  const response = await render("/lab");
  assert.equal(response.status, 200);
  const html = await response.text();
  for (const label of ["TOKEN EXPOSURE", "FORMJACKING", "XSS DATA FLOW", "CLICKJACKING", "CORS", "OPEN REDIRECT"]) {
    assert.match(html, new RegExp(label, "i"));
  }
  assert.match(html, /Verify protections safely/i);
  assert.match(html, /CORS \/ POLICY REVIEW/i);
  assert.match(html, /Inspect API response/i);
});

test("allows only the dedicated frame target to be embedded by the same origin", async () => {
  const response = await render("/frame-target");
  assert.equal(response.status, 200);
  assert.equal(response.headers.get("x-frame-options"), "SAMEORIGIN");
  assert.match(response.headers.get("content-security-policy") ?? "", /frame-ancestors 'self'/);
});

test("renders the privacy and permission model", async () => {
  const response = await render("/privacy");
  assert.equal(response.status, 200);
  const html = await response.text();
  assert.match(html, /Your website stays your website/i);
  assert.match(html, /activeTab/);
  assert.match(html, /never sent to an analytics or scanning service/i);
});

test("renders a localhost-only vulnerable target with corrected mode", async () => {
  const response = await render("/playground");
  assert.equal(response.status, 200);
  const html = await response.text();
  assert.match(html, /CampusCart/);
  assert.match(html, /CROSS-ORIGIN FORM/);
  assert.match(html, /DOM XSS/);
  assert.match(html, /OPEN REDIRECT/);
  assert.match(html, /Apply safer implementation/);
  assert.match(html, /Authorized localhost testing only/);
});

test("release setup pins local ports and ships a one-command launcher", async () => {
  const { readFile } = await import("node:fs/promises");
  const vite = await readFile(new URL("../vite.config.ts", import.meta.url), "utf8");
  const launcher = await readFile(new URL("../scripts/traceglass.mjs", import.meta.url), "utf8");
  assert.match(vite, /strictPort:\s*true/);
  assert.match(launcher, /\[3000, 4000\]/);
  assert.match(launcher, /"--host", "localhost"/);
});
