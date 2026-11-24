const auditHistoryKey = "traceglass_audit_history";
const hostedDashboard = "https://traceglass-student-security.simplebroth2.chatgpt.site/#audit";
let activeTab = null;
let activeAudit = null;

const element = (id) => document.getElementById(id);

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

function pageIdentity(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    if (!['http:', 'https:'].includes(parsed.protocol)) return null;
    return {
      page: `${parsed.origin}${sanitizePathname(parsed.pathname)}`,
      host: parsed.host,
      path: parsed.pathname || "/",
      local: ["localhost", "127.0.0.1"].includes(parsed.hostname),
    };
  } catch {
    return null;
  }
}

function renderAudit(audit) {
  activeAudit = audit ?? null;
  const findings = audit?.findings ?? [];
  const high = findings.filter((finding) => finding.severity === "high").length;
  const review = findings.filter((finding) => finding.severity === "medium").length;
  const low = findings.filter((finding) => finding.severity === "low").length;
  element("high").textContent = high;
  element("review").textContent = review;
  element("low").textContent = low;
  element("score").textContent = typeof audit?.score === "number" ? `${audit.score}` : "--";
  element("count").textContent = String(findings.length).padStart(2, "0");
  element("duration").textContent = audit ? `${audit.durationMs} ms` : "--";
  element("state").textContent = audit?.status ?? "Not tested";
  element("result-copy").textContent = audit
    ? findings[0]?.title ?? "No browser-side findings in this passive review."
    : "Run an audit to find browser-side security gaps and practical fixes.";
  element("open").disabled = !audit;
}

function showError(message) {
  element("state").textContent = "Could not audit";
  element("result-copy").textContent = message;
}

function sendAudit(tabId, callback) {
  chrome.tabs.sendMessage(tabId, { type: "RUN_SECURITY_AUDIT" }, (response) => {
    if (!chrome.runtime.lastError && response) {
      callback(response);
      return;
    }
    chrome.scripting.executeScript(
      { target: { tabId, frameIds: [0] }, files: ["auditor.js"] },
      () => {
        if (chrome.runtime.lastError) {
          callback({ error: "Chrome does not allow extensions to inspect this page. Open a normal HTTP or HTTPS website and try again." });
          return;
        }
        chrome.tabs.sendMessage(tabId, { type: "RUN_SECURITY_AUDIT" }, (injectedResponse) => {
          if (chrome.runtime.lastError || !injectedResponse) {
            callback({ error: "The passive auditor could not start on this page. Refresh the page and try again." });
            return;
          }
          callback(injectedResponse);
        });
      },
    );
  });
}

chrome.tabs.query({ active: true, currentWindow: true }, ([tab]) => {
  activeTab = tab;
  const identity = pageIdentity(tab?.url);
  if (!tab || !identity) {
    element("site").textContent = "This page cannot be audited";
    element("scope").textContent = "Open a normal HTTP or HTTPS website.";
    renderAudit(null);
    return;
  }

  element("site").textContent = identity.host;
  element("scope").textContent = identity.local
    ? `${identity.path} · local development review`
    : `${identity.path} · permission-on-click review`;
  element("scan").disabled = false;

  chrome.storage.local.get({ [auditHistoryKey]: [] }, (data) => {
    const matchingAudit = data[auditHistoryKey].find((audit) => audit.url === identity.page) ?? null;
    renderAudit(matchingAudit);
  });
});

chrome.storage.onChanged.addListener((changes) => {
  const identity = pageIdentity(activeTab?.url);
  if (!identity || !changes[auditHistoryKey]) return;
  const history = changes[auditHistoryKey].newValue ?? [];
  renderAudit(history.find((audit) => audit.url === identity.page) ?? null);
});

element("scan").addEventListener("click", () => {
  if (!activeTab?.id) return;
  const button = element("scan");
  button.disabled = true;
  element("scan-label").textContent = "Auditing...";
  element("state").textContent = "Inspecting";
  element("result-copy").textContent = "Reviewing forms, links, browser storage names, embedded content, resources, and response headers.";
  sendAudit(activeTab.id, (response) => {
    button.disabled = false;
    element("scan-label").textContent = "Audit again";
    if (response?.error) {
      showError(response.error);
      return;
    }
    renderAudit(response?.audit);
  });
});

element("open").addEventListener("click", () => {
  if (!activeAudit) return;
  chrome.tabs.create({ url: chrome.runtime.getURL(`report.html?audit=${encodeURIComponent(activeAudit.id)}`) });
});
element("dashboard").addEventListener("click", () => chrome.tabs.create({ url: hostedDashboard }));
element("lab").addEventListener("click", () => chrome.tabs.create({ url: "http://localhost:3000/playground" }));
element("clear").addEventListener("click", () => {
  chrome.runtime.sendMessage({ type: "CLEAR_AUDITS" }, () => renderAudit(null));
});
