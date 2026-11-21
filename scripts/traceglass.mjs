import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import net from "node:net";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const production = process.argv.includes("--production");
const receiverEntry = join(root, "receiver", "server.mjs");
const viteEntry = join(root, "node_modules", "vite", "bin", "vite.js");
const productionEntry = join(root, "dist", "server", "index.js");
const children = new Set();
let stopping = false;

function portIsBusy(port) {
  return new Promise((resolve) => {
    const socket = net.createConnection({ host: "localhost", port });
    const finish = (busy) => {
      socket.removeAllListeners();
      socket.destroy();
      resolve(busy);
    };
    socket.setTimeout(500);
    socket.once("connect", () => finish(true));
    socket.once("timeout", () => finish(false));
    socket.once("error", () => finish(false));
  });
}

function stop(exitCode = 0) {
  if (stopping) return;
  stopping = true;
  for (const child of children) {
    if (!child.killed) child.kill("SIGTERM");
  }
  process.exitCode = exitCode;
}

function launch(label, args) {
  const child = spawn(process.execPath, args, {
    cwd: root,
    env: { ...process.env },
    stdio: "inherit",
    windowsHide: false,
  });
  children.add(child);
  child.once("exit", (code) => {
    children.delete(child);
    if (stopping) return;
    console.error(`${label} stopped unexpectedly${code == null ? "." : ` with code ${code}.`}`);
    stop(code || 1);
  });
  child.once("error", (error) => {
    console.error(`${label} failed to start: ${error.message}`);
    stop(1);
  });
}

if (!existsSync(viteEntry)) {
  console.error("Traceglass dependencies are missing. Run: npm.cmd install");
  process.exit(1);
}
if (production && !existsSync(productionEntry)) {
  console.error("The production build is missing. Run: npm.cmd run build");
  process.exit(1);
}

const busyPorts = (await Promise.all([3000, 4000].map(async (port) =>
  await portIsBusy(port) ? port : null
))).filter(Boolean);
if (busyPorts.length) {
  console.error(`Traceglass could not start because port${busyPorts.length > 1 ? "s" : ""} ${busyPorts.join(", ")} ${busyPorts.length > 1 ? "are" : "is"} already in use.`);
  console.error("Close the older Traceglass terminal, then try again.");
  process.exit(1);
}

console.log("\nTRACEGLASS / LOCAL LAB");
console.log("Dashboard  http://localhost:3000");
console.log("Receiver   http://localhost:4000");
console.log("Press Ctrl+C to stop both services.\n");

launch("Receiver", [receiverEntry]);
launch("Website", production
  ? [viteEntry, "preview", "--port", "3000", "--host", "localhost", "--strictPort"]
  : [viteEntry, "dev", "--port", "3000", "--host", "localhost", "--strictPort"]);

process.on("SIGINT", () => stop(0));
process.on("SIGTERM", () => stop(0));
process.on("exit", () => {
  for (const child of children) {
    if (!child.killed) child.kill("SIGTERM");
  }
});
