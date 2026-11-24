import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import test from "node:test";

test("local receiver authorizes origins, redacts values, and bounds stored events", async (t) => {
  const port = 4197;
  const child = spawn(process.execPath, ["receiver/server.mjs"], {
    cwd: new URL("../", import.meta.url),
    env: { ...process.env, TRACEGLASS_RECEIVER_PORT: String(port) },
    stdio: ["ignore", "pipe", "pipe"],
  });
  t.after(() => child.kill());
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("receiver startup timed out")), 5000);
    child.stdout.on("data", (data) => {
      if (String(data).includes("receiver ready")) {
        clearTimeout(timer);
        resolve();
      }
    });
    child.once("error", reject);
  });

  const base = `http://127.0.0.1:${port}`;
  const allowed = { origin: "http://localhost:3000" };
  const health = await fetch(`${base}/health`).then((response) => response.json());
  assert.equal(health.status, "ok");
  assert.equal(health.events, 0);

  const preflight = await fetch(`${base}/collect`, { method: "OPTIONS", headers: allowed });
  assert.equal(preflight.status, 204);
  assert.equal(preflight.headers.get("access-control-allow-origin"), allowed.origin);

  const denied = await fetch(`${base}/collect?access_token=REAL-SECRET`, {
    headers: { origin: "https://evil.example" },
  });
  assert.equal(denied.status, 403);

  const accepted = await fetch(`${base}/collect?session_token=SYNTHETIC-VALUE&scenario=test`, { headers: allowed });
  assert.equal(accepted.status, 200);
  const delivered = await fetch(`${base}/events`, { headers: allowed }).then((response) => response.json());
  assert.equal(delivered.events.length, 1);
  assert.deepEqual(delivered.events[0].queryFields, ["session_token", "scenario"]);
  assert.ok(!JSON.stringify(delivered).includes("SYNTHETIC-VALUE"));
  assert.ok(!JSON.stringify(delivered).includes("REAL-SECRET"));

  const oversized = await fetch(`${base}/collect`, {
    method: "POST",
    headers: { ...allowed, "content-type": "application/x-www-form-urlencoded" },
    body: `field=${"x".repeat(10_001)}`,
  });
  assert.equal(oversized.status, 413);

  const cors = await fetch(`${base}/cors-data`);
  assert.equal(cors.headers.get("access-control-allow-origin"), "*");
  assert.equal((await cors.json()).synthetic, true);

  await fetch(`${base}/events`, { method: "DELETE", headers: allowed });
  const cleared = await fetch(`${base}/events`, { headers: allowed }).then((response) => response.json());
  assert.equal(cleared.events.length, 0);
});
