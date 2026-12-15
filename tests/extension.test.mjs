import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import test from "node:test";

const root = new URL("../", import.meta.url);
const execFileAsync = promisify(execFile);
const read = (path) => readFile(new URL(path, root), "utf8");

test("every extension script parses as JavaScript", async () => {
  for (const file of ["auditor.js", "background.js", "content.js", "page-monitor.js", "popup.js", "report.js"]) {
    await execFileAsync(process.execPath, ["--check", fileURLToPath(new URL(`extension/${file}`, root))]);
  }
});

test("permission-on-click auditing avoids permanent all-sites access", async () => {
  const manifest = JSON.parse(await read("extension/manifest.json"));
  assert.ok(manifest.permissions.includes("activeTab"));
  assert.ok(manifest.permissions.includes("scripting"));
  assert.ok(!manifest.permissions.includes("tabs"));
  assert.ok(!manifest.host_permissions.includes("<all_urls>"));
  assert.ok(manifest.content_scripts.some((entry) => entry.js.includes("auditor.js")));
  assert.ok(manifest.content_scripts.some((entry) =>
    entry.matches.includes("https://traceglass-student-security.simplebroth2.chatgpt.site/*") &&
    entry.js.includes("content.js")
  ));
});

test("passive auditor provides teaching fields, confidence, coverage, and prioritized rules", async () => {
  const source = await read("extension/auditor.js");
  for (const rule of [
    "URL-TOKEN-001", "URL-PATH-CREDENTIAL-001", "FORM-ORIGIN-001", "FORM-METHOD-001", "FORM-TRANSPORT-001",
    "WEB-STORAGE-AUTH-001", "COOKIE-HTTPONLY-001", "REDIRECT-DEST-001",
    "DOM-XSS-HEURISTIC-001", "MIXED-CONTENT-001", "SRI-SCRIPT-001",
    "IFRAME-SANDBOX-001", "CSP-HEADER-001", "CSP-WEAK-001", "FRAME-POLICY-001",
    "REFERRER-POLICY-001", "NOSNIFF-HEADER-001", "PERMISSIONS-POLICY-001", "HSTS-HEADER-001",
  ]) assert.match(source, new RegExp(rule));
  for (const field of ["attack", "impact", "verification", "confidence", "coverage", "limitations"]) {
    assert.match(source, new RegExp(`\\b${field}\\b`));
  }
  assert.match(source, /findings\.sort/);
  assert.match(source, /new Map\(\)/);
  assert.match(source, /score === null/);
  assert.match(source, /fetch\(headerRequestUrl/);
  assert.match(source, /sanitizePathname/);
});

test("privacy controls never retain token fragments or full query URLs", async () => {
  const auditor = await read("extension/auditor.js");
  const content = await read("extension/content.js");
  const monitor = await read("extension/page-monitor.js");
  const combined = `${auditor}\n${content}\n${monitor}`;
  assert.doesNotMatch(combined, /last4|slice\(-4\)/);
  assert.doesNotMatch(auditor, /fetch\(pageUrl\.href/);
  assert.match(content, /\[redacted\]/);
  assert.match(monitor, /SecurityError/);
});

test("ordinary target pages cannot use the dashboard storage bridge", async () => {
  const source = await read("extension/content.js");
  assert.match(source, /if \(!isDashboardPage\(\)\) return;/);
  assert.match(source, /TRACEGLASS_STORAGE_UPDATED.*!isDashboardPage/s);
  assert.match(source, /localTestOrigins\.has\(location\.origin\) && location\.pathname === "\/"/);
  assert.doesNotMatch(source, /meta\[name=["']traceglass-dashboard/);
});

test("local protection is confined to controlled practice routes", async () => {
  const content = await read("extension/content.js");
  const monitor = await read("extension/page-monitor.js");
  assert.match(content, /\["\/lab", "\/playground", "\/frame-target"\]/);
  assert.match(content, /http:\/\/localhost:3000/);
  assert.match(content, /if \(!isLocalTestPage\(\)\) return;/);
  assert.match(monitor, /http:\/\/localhost:3000/);
  assert.match(monitor, /location\.pathname !== "\/lab"/);
  assert.match(monitor, /throw new DOMException/);
  assert.doesNotMatch(monitor, /status:\s*200/);
});

test("popup rejects stale cross-site audits and injects only after explicit activation", async () => {
  const html = await read("extension/popup.html");
  const script = await read("extension/popup.js");
  assert.match(html, /Audit this page/);
  assert.match(html, /No page data uploaded/);
  assert.match(html, /Open full report/);
  assert.match(html, /Practice target/);
  assert.match(script, /chrome\.scripting\.executeScript/);
  assert.match(script, /audit\.url === identity\.page/);
  assert.match(script, /\['http:', 'https:'\]/);
});

test("extension-native report explains abuse, impact, fixes, and retesting without unsafe rendering", async () => {
  const html = await read("extension/report.html");
  const script = await read("extension/report.js");
  for (const label of ["HOW AN ATTACKER COULD USE THIS", "WHAT COULD HAPPEN", "HOW TO SECURE IT", "VERIFY THE FIX"]) {
    assert.match(html, new RegExp(label));
  }
  assert.match(script, /textContent/);
  assert.doesNotMatch(script, /innerHTML/);
  assert.match(script, /navigator\.clipboard\.writeText/);
});

test("package and extension release versions stay aligned", async () => {
  const manifest = JSON.parse(await read("extension/manifest.json"));
  const pkg = JSON.parse(await read("package.json"));
  assert.equal(manifest.version, pkg.version);
});

test("site worker applies browser security headers with a route-specific frame policy", async () => {
  const worker = await read("worker/index.ts");
  for (const header of ["Content-Security-Policy", "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy", "Strict-Transport-Security"]) {
    assert.match(worker, new RegExp(header));
  }
  assert.match(worker, /url\.pathname === "\/frame-target"/);
  assert.match(worker, /frame-ancestors/);
  assert.match(worker, /localPractice/);
});
