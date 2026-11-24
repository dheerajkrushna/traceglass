import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import vm from "node:vm";

const extensionSender = {
  url: "chrome-extension://traceglass/report.html",
  frameId: 0,
};
const labSender = {
  tab: { id: 4, url: "http://localhost:3000/lab" },
  frameId: 0,
};
const siteSender = {
  tab: { id: 8, url: "https://student.example/app?access_token=CANARY-SHOULD-NOT-PERSIST" },
  frameId: 0,
};

async function createHarness() {
  const source = await readFile(new URL("../extension/background.js", import.meta.url), "utf8");
  const storage = {};
  let listener;
  let installedListener;
  const chrome = {
    runtime: {
      lastError: null,
      getURL(path = "") { return `chrome-extension://traceglass/${path}`; },
      onMessage: { addListener(value) { listener = value; } },
      onInstalled: { addListener(value) { installedListener = value; } },
    },
    storage: {
      local: {
        get(defaults, callback) {
          callback(Object.fromEntries(Object.entries(defaults).map(([key, value]) => [key, storage[key] ?? value])));
        },
        set(values, callback) { Object.assign(storage, values); callback?.(); },
      },
    },
    action: { setBadgeBackgroundColor() {}, setBadgeText() {} },
    tabs: { query(_query, callback) { callback([]); }, sendMessage() {} },
  };
  vm.runInNewContext(source, { chrome, crypto, URL });
  const send = (message, sender = extensionSender) => new Promise((resolve) => listener(message, sender, resolve));
  return { send, storage, install: () => installedListener?.({ reason: "update" }) };
}

test("completed controlled cases are archived and can be restored", async () => {
  const { send } = await createHarness();
  await send({ type: "START_CASE" }, labSender);
  const base = { scenario: "Token exposure", outcome: "Contained", rule: "URL-TOKEN-001", mapping: [] };
  await send({ type: "ADD_EVENT", event: { id: "case-1", type: "navigation", ...base } }, labSender);
  await send({ type: "ADD_EVENT", event: { id: "case-2", type: "mitigation", ...base } }, labSender);
  const result = await send({ type: "GET_HISTORY" });
  assert.equal(result.history.length, 1);
  assert.equal(result.history[0].scenario, "Token exposure");
  assert.equal(result.history[0].events.length, 2);
  await send({ type: "CLEAR_EVENTS" });
  const restored = await send({ type: "RESTORE_CASE", id: result.history[0].id });
  assert.equal(restored.events.length, 2);
  assert.equal(restored.events[0].id, "case-1");
});

test("untrusted pages cannot read or clear extension history", async () => {
  const { send, storage } = await createHarness();
  storage.traceglass_audit_history = [{ id: "private-audit" }];
  const hostileSender = { tab: { id: 9, url: "http://localhost:3000/hostile" }, frameId: 0 };
  const read = await send({ type: "GET_AUDIT_HISTORY" }, hostileSender);
  const clear = await send({ type: "CLEAR_AUDITS" }, hostileSender);
  assert.equal(read.error, "Not authorized");
  assert.equal(clear.error, "Not authorized");
  assert.equal(storage.traceglass_audit_history.length, 1);
});

test("audits are sanitized, stored locally, and selected through history", async () => {
  const { send, storage } = await createHarness();
  const canary = "CANARY-SHOULD-NOT-PERSIST";
  const audit = {
    id: "audit-1",
    url: `https://student.example/app?access_token=${canary}`,
    origin: "https://student.example",
    title: `Student app access_token=${canary}`,
    findings: [{
      id: "finding-1",
      rule: "URL-TOKEN-001",
      title: "Token in URL",
      severity: "high",
      confidence: "confirmed",
      category: "Data exposure",
      summary: "A credential is exposed.",
      attack: `access_token=${canary}`,
      impact: "Account access",
      evidence: `access_token=${canary}`,
      fix: "Remove the credential.",
      code: "Authorization: Bearer <token>",
      verification: "Audit again.",
      mapping: ["CWE-598"],
    }],
    score: 78,
    grade: "C",
    checks: 18,
    coverage: { status: "Complete", percent: 100, headersInspected: true },
    limitations: ["Passive review"],
  };
  const saved = await send({ type: "SAVE_AUDIT", audit }, siteSender);
  assert.equal(saved.audit.url, "https://student.example/app");
  assert.equal(saved.audit.findings[0].evidence, "access_token=[redacted]");
  assert.ok(!JSON.stringify(storage).includes(canary));
  const history = await send({ type: "GET_AUDIT_HISTORY" });
  assert.equal(history.auditHistory.length, 1);
  const cleared = await send({ type: "CLEAR_AUDITS" });
  assert.equal(cleared.audit, null);
});

test("upgrade migration removes legacy token fragments and bounds stored history", async () => {
  const { install, storage } = await createHarness();
  storage.traceglass_events = [{
    id: "legacy-event",
    timestamp: Date.now(),
    time: "12:00:00",
    type: "detection",
    title: "Sensitive token found",
    detail: "session_token=****7A21",
    severity: "high",
    scenario: "Token exposure",
    rule: "URL-TOKEN-001",
    reason: "Legacy record",
    mapping: ["CWE-598"],
    outcome: "Contained",
  }];
  storage.traceglass_audit_history = [{
    id: "legacy-audit",
    url: "https://student.example/reset/CANARY123456?access_token=CANARY-SHOULD-NOT-PERSIST",
    title: "Legacy audit",
    findings: [],
    score: 80,
    checks: 9,
  }];
  install();
  const serialized = JSON.stringify(storage);
  assert.ok(!serialized.includes("7A21"));
  assert.ok(!serialized.includes("CANARY-SHOULD-NOT-PERSIST"));
  assert.match(storage.traceglass_audit_history[0].url, /\/reset\/\[redacted\]$/);
  assert.equal(storage.traceglass_storage_schema, 2);
});
