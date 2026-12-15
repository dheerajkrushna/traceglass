const CURRENT = "traceglass_events";
const HISTORY = "traceglass_history";
const LATEST_AUDIT = "traceglass_latest_audit";
const AUDIT_HISTORY = "traceglass_audit_history";
const STORAGE_SCHEMA = "traceglass_storage_schema";
const HOSTED_DASHBOARD_ORIGIN = "https://traceglass-student-security.simplebroth2.chatgpt.site";
const LOCAL_DASHBOARD_ORIGINS = new Set(["http://localhost:3000", "http://127.0.0.1:3000"]);
const LOCAL_TEST_PATHS = new Set(["/lab", "/playground", "/frame-target"]);
const LOCAL_TEST_ORIGINS = new Set(["http://localhost:3000", "http://127.0.0.1:3000"]);

const redactSensitive = (value) => String(value ?? "")
  .replace(/\bBearer\s+[a-z0-9._~+/=-]{6,}/gi, "Bearer [redacted]")
  .replace(/\beyJ[a-z0-9_-]{8,}\.[a-z0-9_-]{8,}\.[a-z0-9_-]{6,}\b/gi, "[redacted-jwt]")
  .replace(
    /\b(session_token|access_token|auth_token|id_token|refresh_token|api_key|apikey|jwt|password|secret)\s*([:=])\s*([a-z0-9*._~+/=-]{4,})/gi,
    "$1$2[redacted]",
  );
const safeString = (value, max = 500) => redactSensitive(value).slice(0, max);
const safeArray = (value, max = 10) => Array.isArray(value) ? value.slice(0, max) : [];

function sanitizePathname(pathname) {
  const segments = pathname.split("/");
  return segments.map((segment, index) => {
    let decoded = segment;
    let previous = segments[index - 1] || "";
    try {
      decoded = decodeURIComponent(segment);
      previous = decodeURIComponent(previous);
    } catch {
      // Keep the encoded segment when decoding fails.
    }
    const jwtLike = /^eyJ[a-z0-9_-]{8,}\.[a-z0-9_-]{8,}\.[a-z0-9_-]{6,}$/i.test(decoded);
    const credentialRoute = /^(?:token|session|secret|jwt|reset|verify|invite|magic|api[-_]?key)$/i.test(previous);
    const opaqueCredential = decoded.length >= 10 && /\d/.test(decoded);
    const embeddedCredential = /(?:token|session|secret|jwt|api[-_]?key)[=_-][a-z0-9._~-]{8,}/i.test(decoded);
    return jwtLike || embeddedCredential || (credentialRoute && opaqueCredential) ? "[redacted]" : segment;
  }).join("/");
}

function senderUrl(sender) {
  try {
    return new URL(sender.url || sender.tab?.url || "");
  } catch {
    return null;
  }
}

function isExtensionPage(sender) {
  return (sender.url || "").startsWith(chrome.runtime.getURL(""));
}

function isHostedDashboard(sender) {
  const url = senderUrl(sender);
  return url?.origin === HOSTED_DASHBOARD_ORIGIN && sender.frameId === 0;
}

function isDashboard(sender) {
  const url = senderUrl(sender);
  return isHostedDashboard(sender) || Boolean(
    url && sender.frameId === 0 && LOCAL_DASHBOARD_ORIGINS.has(url.origin) && url.pathname === "/",
  );
}

function isLocalTestSender(sender) {
  const url = senderUrl(sender);
  return Boolean(
    url &&
    LOCAL_TEST_ORIGINS.has(url.origin) &&
    LOCAL_TEST_PATHS.has(url.pathname),
  );
}

function canManageStoredState(sender) {
  return isExtensionPage(sender) || isDashboard(sender);
}

function sanitizeFinding(input) {
  const severity = ["high", "medium", "low", "info"].includes(input?.severity)
    ? input.severity
    : "info";
  const confidence = ["confirmed", "review"].includes(input?.confidence)
    ? input.confidence
    : "review";
  return {
    id: safeString(input?.id || crypto.randomUUID(), 80),
    rule: safeString(input?.rule, 80),
    title: safeString(input?.title, 180),
    severity,
    confidence,
    category: safeString(input?.category, 100),
    summary: safeString(input?.summary, 700),
    attack: safeString(input?.attack, 1000),
    impact: safeString(input?.impact, 700),
    evidence: safeString(input?.evidence, 700),
    fix: safeString(input?.fix, 1200),
    code: safeString(input?.code, 1200),
    verification: safeString(input?.verification, 900),
    mapping: safeArray(input?.mapping, 8).map((item) => safeString(item, 80)),
  };
}

function sanitizeAudit(input, sender) {
  const source = senderUrl(sender);
  if (!source || !["http:", "https:"].includes(source.protocol)) return null;
  let auditedUrl;
  try {
    auditedUrl = new URL(input?.url);
  } catch {
    return null;
  }
  if (!["http:", "https:"].includes(auditedUrl.protocol) || auditedUrl.origin !== source.origin) return null;
  const score = Number.isFinite(input?.score) ? Math.max(0, Math.min(100, Math.round(input.score))) : null;
  const findings = safeArray(input?.findings, 50).map(sanitizeFinding);
  const summary = findings.reduce((counts, item) => {
    counts[item.severity] += 1;
    return counts;
  }, { high: 0, medium: 0, low: 0, info: 0 });
  return {
    id: safeString(input?.id || crypto.randomUUID(), 80),
    schema: "traceglass.audit.v2",
    version: "1.3.0",
    title: safeString(input?.title || auditedUrl.hostname, 120),
    url: `${auditedUrl.origin}${sanitizePathname(auditedUrl.pathname)}`,
    origin: auditedUrl.origin,
    createdAt: Number.isFinite(input?.createdAt) ? input.createdAt : Date.now(),
    durationMs: Number.isFinite(input?.durationMs) ? Math.max(1, Math.min(60_000, Math.round(input.durationMs))) : 1,
    mode: safeString(input?.mode || "Authorized active-tab review", 80),
    checks: Number.isFinite(input?.checks) ? Math.max(0, Math.min(100, Math.round(input.checks))) : 0,
    score,
    grade: /^[A-F]$/.test(input?.grade || "") ? input.grade : null,
    status: safeString(input?.status || "Review", 60),
    summary,
    coverage: {
      status: input?.coverage?.status === "Complete" ? "Complete" : "Partial",
      percent: Number.isFinite(input?.coverage?.percent) ? Math.max(0, Math.min(100, Math.round(input.coverage.percent))) : 0,
      headersInspected: input?.coverage?.headersInspected === true,
      passive: true,
    },
    findings,
    privacy: "Stored only on this device: page title, origin/path, and sanitized findings. Form values, credentials, page body, and query strings are never stored.",
    limitations: safeArray(input?.limitations, 6).map((item) => safeString(item, 300)),
  };
}

function sanitizeStoredAudit(input) {
  if (!input?.url) return null;
  return sanitizeAudit(input, { url: input.url });
}

function sanitizeEvent(input) {
  if (!input || !["navigation", "detection", "mitigation"].includes(input.type)) return null;
  return {
    id: safeString(input.id || crypto.randomUUID(), 80),
    timestamp: Number.isFinite(input.timestamp) ? input.timestamp : Date.now(),
    time: safeString(input.time, 20),
    type: input.type,
    title: safeString(input.title, 120),
    detail: safeString(input.detail, 300),
    severity: input.severity === "high" ? "high" : "info",
    scenario: safeString(input.scenario, 80),
    rule: safeString(input.rule, 80),
    reason: safeString(input.reason, 400),
    mapping: safeArray(input.mapping, 6).map((item) => safeString(item, 80)),
    outcome: safeString(input.outcome, 40),
  };
}

const sanitizeEvents = (input) => safeArray(input, 80).map(sanitizeEvent).filter(Boolean);

function sanitizeCase(input) {
  const events = sanitizeEvents(input?.events);
  if (!events.length) return null;
  return {
    id: safeString(input?.id || events[0].id, 80),
    scenario: safeString(input?.scenario || events[0].scenario || "Unknown", 80),
    outcome: safeString(input?.outcome || events.at(-1)?.outcome || "Observed", 40),
    closedAt: Number.isFinite(input?.closedAt) ? input.closedAt : Date.now(),
    events,
  };
}

const sanitizeHistory = (input) => safeArray(input, 10).map(sanitizeCase).filter(Boolean);

function caseRecord(events) {
  return {
    id: events[0]?.id ?? crypto.randomUUID(),
    scenario: events[0]?.scenario ?? "Unknown",
    outcome: events.at(-1)?.outcome ?? "Observed",
    closedAt: Date.now(),
    events,
  };
}

function mergeHistory(history, events) {
  if (!events.length) return history;
  const record = caseRecord(events);
  return [record, ...history.filter((item) => item.id !== record.id)].slice(0, 10);
}

function updateBadge(event, tabId) {
  if (!Number.isInteger(tabId)) return;
  if (event?.type === "mitigation") {
    chrome.action.setBadgeBackgroundColor({ color: event.outcome === "Contained" ? "#147D64" : "#2855D9", tabId });
    chrome.action.setBadgeText({ text: event.outcome === "Contained" ? "OK" : "!", tabId });
  } else if (event?.title === "Rule matched" && event.severity === "high") {
    chrome.action.setBadgeBackgroundColor({ color: "#B9381D", tabId });
    chrome.action.setBadgeText({ text: "1", tabId });
  }
}

function clearBadge(tabId) {
  chrome.action.setBadgeText(Number.isInteger(tabId) ? { text: "", tabId } : { text: "" });
}

function updateAuditBadge(audit, tabId) {
  if (!Number.isInteger(tabId)) return;
  const actionable = audit.findings.filter((item) => ["high", "medium"].includes(item.severity)).length;
  chrome.action.setBadgeBackgroundColor({ color: actionable ? "#B9381D" : "#147D64", tabId });
  chrome.action.setBadgeText({ text: actionable ? String(Math.min(actionable, 99)) : "OK", tabId });
}

function notifyHostedDashboard() {
  chrome.tabs.query({ url: [`${HOSTED_DASHBOARD_ORIGIN}/*`, "http://localhost:3000/", "http://127.0.0.1:3000/"] }, (tabs) => {
    for (const tab of tabs) {
      if (tab.id) chrome.tabs.sendMessage(tab.id, { type: "TRACEGLASS_STORAGE_UPDATED" }, () => void chrome.runtime.lastError);
    }
  });
}

chrome.runtime.onInstalled.addListener(() => {
  chrome.storage.local.get({
    [LATEST_AUDIT]: null,
    [AUDIT_HISTORY]: [],
    [CURRENT]: [],
    [HISTORY]: [],
  }, (data) => {
    const latest = sanitizeStoredAudit(data[LATEST_AUDIT]);
    const audits = safeArray(data[AUDIT_HISTORY], 30).map(sanitizeStoredAudit).filter(Boolean);
    if (latest && !audits.some((item) => item.id === latest.id)) audits.unshift(latest);
    chrome.storage.local.set({
      [LATEST_AUDIT]: latest || audits[0] || null,
      [AUDIT_HISTORY]: audits.slice(0, 30),
      [CURRENT]: sanitizeEvents(data[CURRENT]),
      [HISTORY]: sanitizeHistory(data[HISTORY]),
      [STORAGE_SCHEMA]: 2,
    });
  });
});

chrome.runtime.onMessage.addListener((message, sender, respond) => {
  const tabId = sender.tab?.id;

  if (message.type === "SAVE_AUDIT") {
    const audit = sanitizeAudit(message.audit, sender);
    if (!audit) {
      respond({ error: "Invalid audit payload" });
      return false;
    }
    chrome.storage.local.get({ [AUDIT_HISTORY]: [] }, (data) => {
      const existing = safeArray(data[AUDIT_HISTORY], 30).map(sanitizeStoredAudit).filter(Boolean);
      const history = [audit, ...existing.filter((item) => item.id !== audit.id)].slice(0, 30);
      chrome.storage.local.set({ [LATEST_AUDIT]: audit, [AUDIT_HISTORY]: history }, () => {
        if (chrome.runtime.lastError) {
          respond({ error: "Audit storage is unavailable" });
          return;
        }
        updateAuditBadge(audit, tabId);
        notifyHostedDashboard();
        respond({ audit, auditHistory: history });
      });
    });
    return true;
  }

  if (["GET_LATEST_AUDIT", "GET_AUDIT_HISTORY", "CLEAR_AUDITS", "GET_EVENTS", "GET_HISTORY", "CLEAR_EVENTS", "CLEAR_HISTORY", "RESTORE_CASE"].includes(message.type) && !canManageStoredState(sender)) {
    respond({ error: "Not authorized" });
    return false;
  }

  if (["START_CASE", "ADD_EVENT"].includes(message.type) && !isLocalTestSender(sender)) {
    respond({ error: "Test events are accepted only from the controlled local Traceglass pages." });
    return false;
  }

  if (message.type === "GET_LATEST_AUDIT") {
    chrome.storage.local.get({ [LATEST_AUDIT]: null }, (data) => respond({ audit: sanitizeStoredAudit(data[LATEST_AUDIT]) }));
    return true;
  }
  if (message.type === "GET_AUDIT_HISTORY") {
    chrome.storage.local.get({ [AUDIT_HISTORY]: [] }, (data) => respond({
      auditHistory: safeArray(data[AUDIT_HISTORY], 30).map(sanitizeStoredAudit).filter(Boolean),
    }));
    return true;
  }
  if (message.type === "CLEAR_AUDITS") {
    chrome.storage.local.set({ [LATEST_AUDIT]: null, [AUDIT_HISTORY]: [] }, () => {
      clearBadge();
      notifyHostedDashboard();
      respond({ audit: null, auditHistory: [] });
    });
    return true;
  }
  if (message.type === "START_CASE") {
    chrome.storage.local.get({ [CURRENT]: [], [HISTORY]: [] }, (data) => {
      const current = sanitizeEvents(data[CURRENT]);
      const storedHistory = sanitizeHistory(data[HISTORY]);
      const history = current.length ? mergeHistory(storedHistory, current) : storedHistory;
      chrome.storage.local.set({ [CURRENT]: [], [HISTORY]: history }, () => {
        clearBadge(tabId);
        respond({ events: [], history });
      });
    });
    return true;
  }
  if (message.type === "ADD_EVENT") {
    const event = sanitizeEvent(message.event);
    if (!event) {
      respond({ error: "Invalid event" });
      return false;
    }
    chrome.storage.local.get({ [CURRENT]: [], [HISTORY]: [] }, (data) => {
      const events = [...sanitizeEvents(data[CURRENT]), event].slice(-80);
      const storedHistory = sanitizeHistory(data[HISTORY]);
      const history = event.type === "mitigation" ? mergeHistory(storedHistory, events) : storedHistory;
      chrome.storage.local.set({ [CURRENT]: events, [HISTORY]: history }, () => {
        updateBadge(event, tabId);
        notifyHostedDashboard();
        respond({ events, history });
      });
    });
    return true;
  }
  if (message.type === "RESTORE_CASE") {
    chrome.storage.local.get({ [HISTORY]: [] }, (data) => {
      const history = sanitizeHistory(data[HISTORY]);
      const record = history.find((item) => item.id === message.id);
      if (!record) return respond({ error: "Case not found", history });
      const events = record.events;
      chrome.storage.local.set({ [CURRENT]: events }, () => respond({ events, history }));
    });
    return true;
  }
  if (message.type === "GET_EVENTS") {
    chrome.storage.local.get({ [CURRENT]: [] }, (data) => respond({ events: sanitizeEvents(data[CURRENT]) }));
    return true;
  }
  if (message.type === "GET_HISTORY") {
    chrome.storage.local.get({ [HISTORY]: [] }, (data) => respond({ history: sanitizeHistory(data[HISTORY]) }));
    return true;
  }
  if (message.type === "CLEAR_EVENTS") {
    chrome.storage.local.set({ [CURRENT]: [] }, () => {
      clearBadge(tabId);
      notifyHostedDashboard();
      respond({ events: [] });
    });
    return true;
  }
  if (message.type === "CLEAR_HISTORY") {
    chrome.storage.local.set({ [HISTORY]: [] }, () => {
      notifyHostedDashboard();
      respond({ history: [] });
    });
    return true;
  }
  return false;
});
