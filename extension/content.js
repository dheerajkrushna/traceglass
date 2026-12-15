const protectedKeys = new Set([
  "session_token",
  "access_token",
  "auth_token",
  "id_token",
  "refresh_token",
  "api_key",
  "apikey",
  "jwt",
]);
const clock = () => new Date().toLocaleTimeString("en-GB", { hour12: false });

const makeEvent = (type, title, detail, severity, context) => ({
  id: crypto.randomUUID(),
  timestamp: Date.now(),
  time: clock(),
  type,
  title,
  detail,
  severity,
  ...context,
});

const context = (scenario, rule, reason, mapping, outcome = "Contained") => ({
  scenario,
  rule,
  reason,
  mapping,
  outcome,
});

const hostedDashboardOrigin = "https://traceglass-student-security.simplebroth2.chatgpt.site";
const localTestOrigins = new Set(["http://localhost:3000", "http://127.0.0.1:3000"]);
const isHostedDashboard = () => location.origin === hostedDashboardOrigin;
const isDashboardPage = () => isHostedDashboard() || isLocalDashboard();
const isLocalTestPage = () =>
  localTestOrigins.has(location.origin) &&
  ["/lab", "/playground", "/frame-target"].includes(location.pathname);
const isLocalDashboard = () =>
  localTestOrigins.has(location.origin) && location.pathname === "/";
const isTraceglassPage = () => isHostedDashboard() || isLocalDashboard() || isLocalTestPage();

const findProtectedKey = (params) =>
  [...params.keys()].find((key) => protectedKeys.has(key.toLowerCase()));

function publish(type, payload = {}) {
  window.postMessage({ source: "traceglass-extension", type, ...payload }, location.origin);
}

function sendSequence(events, index = 0) {
  if (index >= events.length) return;
  chrome.runtime.sendMessage({ type: "ADD_EVENT", event: events[index] }, (response) => {
    if (response?.events) publish("TRACEGLASS_EVENTS", { events: response.events });
    if (response?.history) publish("TRACEGLASS_HISTORY", { history: response.history });
    sendSequence(events, index + 1);
  });
}

function startCase(events) {
  chrome.runtime.sendMessage({ type: "START_CASE" }, (response) => {
    if (response?.history) publish("TRACEGLASS_HISTORY", { history: response.history });
    sendSequence(events);
  });
}

function showNotice(scenario, rule, outcome = "Contained") {
  document.getElementById("traceglass-notice-host")?.remove();
  const host = document.createElement("div");
  host.id = "traceglass-notice-host";
  host.style.cssText = "position:fixed;right:24px;bottom:24px;z-index:2147483647";
  const root = host.attachShadow({ mode: "closed" });
  const accent = outcome === "Contained" ? "#147d64" : "#2855d9";
  root.innerHTML = `<style>*{box-sizing:border-box}.notice{width:300px;background:#17191d;color:#f4f1ea;border-left:4px solid ${accent};padding:17px 18px;font:13px Segoe UI,Arial,sans-serif;box-shadow:0 14px 40px rgba(0,0,0,.24)}small{display:block;color:#c4c5c4;font:11px Consolas,monospace;letter-spacing:.09em;margin-bottom:10px}strong{display:block;font-size:15px;margin-bottom:6px}code{color:#e4e1da;font-size:11px}</style><div class="notice"><small>TRACEGLASS / ${outcome.toUpperCase()}</small><strong>${scenario}</strong><code>${rule}</code></div>`;
  (document.body ?? document.documentElement).appendChild(host);
  setTimeout(() => host.remove(), 4500);
}

function inspectTokenUrl(rawUrl, domEvent) {
  let url;
  try {
    url = new URL(rawUrl, location.href);
  } catch {
    return false;
  }
  const key = findProtectedKey(url.searchParams);
  if (!key) return false;
  domEvent?.preventDefault();
  const ctx = context(
    "Token exposure",
    "URL-TOKEN-001",
    "A protected parameter appeared in a navigation URL.",
    ["OWASP A04:2025", "CWE-598"],
  );
  startCase([
    makeEvent("navigation", "Navigation requested", `${url.origin}${url.pathname}`, "info", ctx),
    makeEvent("detection", "Sensitive token found", `${key}=[redacted]`, "high", ctx),
    makeEvent("detection", "Rule matched", ctx.rule, "high", ctx),
    makeEvent("mitigation", "Navigation contained", "The credential did not leave the test page", "high", {
      ...ctx,
      reason: "The extension prevented the navigation before transmission.",
    }),
  ]);
  showNotice(ctx.scenario, ctx.rule);
  return true;
}

function inspectRedirect(rawUrl, domEvent) {
  try {
    const url = new URL(rawUrl, location.href);
    const raw = url.searchParams.get("redirect");
    if (!raw) return false;
    const target = new URL(raw, location.href);
    if (target.origin === location.origin) return false;
    domEvent?.preventDefault();
    const ctx = context(
      "Open redirect",
      "REDIRECT-DEST-001",
      "A redirect parameter targeted a different origin.",
      ["OWASP A01:2025", "CWE-601"],
    );
    startCase([
      makeEvent("navigation", "Redirect requested", target.origin + target.pathname, "info", ctx),
      makeEvent("detection", "Untrusted destination found", target.origin, "high", ctx),
      makeEvent("detection", "Rule matched", ctx.rule, "high", ctx),
      makeEvent("mitigation", "Redirect contained", "Navigation stayed on the test page", "high", ctx),
    ]);
    showNotice(ctx.scenario, ctx.rule);
    return true;
  } catch {
    return false;
  }
}

function inspectForm(form, domEvent) {
  try {
    const destination = new URL(form.action || location.href, location.href);
    const sensitive = form.querySelector(
      "[data-traceglass-sensitive],input[type='password'],input[name*='card' i],input[name*='token' i],input[name*='secret' i]",
    );
    if (destination.origin === location.origin || !sensitive) return false;
    domEvent.preventDefault();
    const ctx = context(
      "Formjacking",
      "FORM-ORIGIN-001",
      "A form containing a protected field targeted a different origin.",
      ["OWASP A08:2025", "CWE-830"],
    );
    startCase([
      makeEvent("navigation", "Form submission requested", destination.origin + destination.pathname, "info", ctx),
      makeEvent("detection", "Protected form field found", sensitive.name || sensitive.type, "high", ctx),
      makeEvent("detection", "Rule matched", ctx.rule, "high", ctx),
      makeEvent("mitigation", "Submission contained", "No form values were transmitted", "high", ctx),
    ]);
    showNotice(ctx.scenario, ctx.rule);
    return true;
  } catch {
    return false;
  }
}

function inspectPageSignal(data) {
  if (data.type === "XSS_FETCH_BLOCKED") {
    const ctx = context(
      "XSS data flow",
      "XSS-FLOW-001",
      "A page script attempted to send a protected value to another origin.",
      ["OWASP A05:2025", "CWE-79"],
    );
    startCase([
      makeEvent("navigation", "Script request observed", data.destination, "info", ctx),
      makeEvent("detection", "Protected value in script request", `${data.key}=[redacted]`, "high", ctx),
      makeEvent("detection", "Rule matched", ctx.rule, "high", ctx),
      makeEvent("mitigation", "Script request contained", "The request was rejected with a browser SecurityError", "high", ctx),
    ]);
    showNotice(ctx.scenario, ctx.rule);
    return;
  }

  if (data.type === "CORS_PERMISSIVE") {
    const ctx = context(
      "CORS policy review",
      "CORS-ORIGIN-001",
      "A cross-origin response allowed every origin and needs an intent review.",
      ["OWASP A01:2025", "CWE-942"],
      "Review",
    );
    startCase([
      makeEvent("navigation", "Cross-origin response observed", data.destination, "info", ctx),
      makeEvent("detection", "Wildcard origin found", "access-control-allow-origin: *", "info", ctx),
      makeEvent("detection", "Rule matched", ctx.rule, "info", ctx),
      makeEvent("mitigation", "Server intent review", "Keep * only for deliberately public data; otherwise use an explicit allowlist", "info", ctx),
    ]);
    showNotice(ctx.scenario, ctx.rule, ctx.outcome);
  }
}

function inspectFrame() {
  if (window.top === window.self) return;
  const ctx = context(
    "Clickjacking",
    "FRAME-CONTEXT-001",
    "A protected local page loaded inside another document.",
    ["OWASP A02:2025", "CWE-1021"],
  );
  startCase([
    makeEvent("navigation", "Framed page loaded", location.pathname, "info", ctx),
    makeEvent("detection", "Unexpected frame context", document.referrer || "unknown parent", "high", ctx),
    makeEvent("detection", "Rule matched", ctx.rule, "high", ctx),
    makeEvent("mitigation", "Frame content concealed", "A protective cover hid the framed page", "high", ctx),
  ]);

  const cover = () => {
    if (document.getElementById("traceglass-frame-cover")) return;
    const host = document.createElement("div");
    host.id = "traceglass-frame-cover";
    host.style.cssText = "position:fixed;inset:0;z-index:2147483646";
    const root = host.attachShadow({ mode: "closed" });
    root.innerHTML = '<style>*{box-sizing:border-box}.cover{width:100%;height:100vh;display:grid;place-items:center;background:#17191d;color:#f4f1ea;font:14px Segoe UI,sans-serif}.message{text-align:center}.message b{letter-spacing:.12em}.message p{color:#c4c5c4}</style><div class="cover"><div class="message"><b>TRACEGLASS</b><p>Unexpected frame contained</p></div></div>';
    (document.body ?? document.documentElement).appendChild(host);
    showNotice(ctx.scenario, ctx.rule);
  };

  if (document.readyState === "complete") setTimeout(cover, 0);
  else window.addEventListener("load", () => setTimeout(cover, 0), { once: true });
}

function requestStoredState() {
  for (const [type, runtimeType] of [
    ["TRACEGLASS_EVENTS", "GET_EVENTS"],
    ["TRACEGLASS_HISTORY", "GET_HISTORY"],
    ["TRACEGLASS_AUDIT", "GET_LATEST_AUDIT"],
    ["TRACEGLASS_AUDIT_HISTORY", "GET_AUDIT_HISTORY"],
  ]) {
    chrome.runtime.sendMessage({ type: runtimeType }, (response) => {
      if (type === "TRACEGLASS_AUDIT" && Object.hasOwn(response ?? {}, "audit")) {
        publish(type, { audit: response.audit });
      } else if (type === "TRACEGLASS_AUDIT_HISTORY" && response?.auditHistory) {
        publish(type, { auditHistory: response.auditHistory });
      } else if (type === "TRACEGLASS_EVENTS" && response?.events) {
        publish(type, { events: response.events });
      } else if (type === "TRACEGLASS_HISTORY" && response?.history) {
        publish(type, { history: response.history });
      }
    });
  }
}

document.addEventListener("click", (event) => {
  if (!isLocalTestPage()) return;
  const anchor = event.target.closest?.("a[href]");
  if (anchor && !inspectRedirect(anchor.href, event)) inspectTokenUrl(anchor.href, event);
}, true);

document.addEventListener("submit", (event) => {
  if (!isLocalTestPage()) return;
  if (event.target instanceof HTMLFormElement) inspectForm(event.target, event);
}, true);

window.addEventListener("message", (event) => {
  if (event.source !== window || event.origin !== location.origin) return;
  if (event.data?.source === "traceglass-page-monitor") {
    inspectPageSignal(event.data);
    return;
  }
  if (event.data?.source !== "traceglass-dashboard" || !isTraceglassPage()) return;
  if (event.data.type === "TRACEGLASS_PING") {
    publish("TRACEGLASS_READY");
    return;
  }
  if (!isDashboardPage()) return;

  const messageTypes = {
    TRACEGLASS_GET_EVENTS: "GET_EVENTS",
    TRACEGLASS_CLEAR_EVENTS: "CLEAR_EVENTS",
    TRACEGLASS_GET_HISTORY: "GET_HISTORY",
    TRACEGLASS_CLEAR_HISTORY: "CLEAR_HISTORY",
    TRACEGLASS_RESTORE_CASE: "RESTORE_CASE",
    TRACEGLASS_GET_LATEST_AUDIT: "GET_LATEST_AUDIT",
    TRACEGLASS_GET_AUDIT_HISTORY: "GET_AUDIT_HISTORY",
    TRACEGLASS_CLEAR_AUDITS: "CLEAR_AUDITS",
  };
  const type = messageTypes[event.data.type];
  if (!type) return;
  chrome.runtime.sendMessage({ type, id: event.data.id }, (response) => {
    if (response?.events) publish("TRACEGLASS_EVENTS", { events: response.events });
    if (response?.history) publish("TRACEGLASS_HISTORY", { history: response.history });
    if (Object.hasOwn(response ?? {}, "audit")) publish("TRACEGLASS_AUDIT", { audit: response.audit });
    if (response?.auditHistory) publish("TRACEGLASS_AUDIT_HISTORY", { auditHistory: response.auditHistory });
  });
});

chrome.runtime.onMessage.addListener((message) => {
  if (message.type !== "TRACEGLASS_STORAGE_UPDATED" || !isDashboardPage()) return false;
  requestStoredState();
  return false;
});

const startLocalGuard = () => {
  if (!isLocalTestPage()) return;
  if (window.top !== window.self) inspectFrame();
  else if (location.search && !inspectRedirect(location.href)) inspectTokenUrl(location.href);
};
if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", startLocalGuard, { once: true });
} else {
  startLocalGuard();
}
