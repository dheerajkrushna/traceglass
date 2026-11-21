const latestAuditKey = "traceglass_latest_audit";
let activeTab = null;

const element = (id) => document.getElementById(id);

function isSupported(url) {
  try {
    const parsed = new URL(url);
    return ["localhost", "127.0.0.1"].includes(parsed.hostname) && parsed.protocol === "http:";
  } catch {
    return false;
  }
}

function renderAudit(audit) {
  const findings = audit?.findings ?? [];
  const high = findings.filter((finding) => finding.severity === "high").length;
  const review = findings.filter((finding) => finding.severity === "medium").length;
  element("high").textContent = high;
  element("review").textContent = review;
  element("score").textContent = typeof audit?.score === "number" ? `${audit.score}` : "--";
  element("count").textContent = String(findings.length).padStart(2, "0");
  element("duration").textContent = audit ? `${audit.durationMs} ms` : "--";
  element("state").textContent = audit?.status ?? "Ready";
  element("result-copy").textContent = audit
    ? findings[0]?.title ?? "No risks were found in this quick client-side review."
    : "Run an audit to find browser-side security gaps and exact fixes.";
}

function showError(message) {
  element("state").textContent = "Could not audit";
  element("result-copy").textContent = message;
}

chrome.storage.local.get({ [latestAuditKey]: null }, (data) => renderAudit(data[latestAuditKey]));
chrome.storage.onChanged.addListener((changes) => {
  if (changes[latestAuditKey]) renderAudit(changes[latestAuditKey].newValue ?? null);
});

chrome.tabs.query({ active: true, currentWindow: true }, ([tab]) => {
  activeTab = tab;
  if (!tab || !isSupported(tab.url)) {
    element("site").textContent = "Local site required";
    element("scope").textContent = "Traceglass audits localhost and 127.0.0.1 development sites.";
    return;
  }
  const url = new URL(tab.url);
  element("site").textContent = url.host;
  element("scope").textContent = url.pathname || "/";
  element("scan").disabled = false;
});

element("scan").addEventListener("click", () => {
  if (!activeTab?.id) return;
  const button = element("scan");
  button.disabled = true;
  element("scan-label").textContent = "Auditing...";
  element("state").textContent = "Inspecting";
  element("result-copy").textContent = "Checking forms, links, sensitive URLs, resources, and response headers.";
  chrome.tabs.sendMessage(activeTab.id, { type: "RUN_SECURITY_AUDIT" }, (response) => {
    button.disabled = false;
    element("scan-label").textContent = "Audit again";
    if (chrome.runtime.lastError || response?.error) {
      showError(response?.error || "Reload the page after reloading the extension, then try again.");
      return;
    }
    renderAudit(response?.audit);
  });
});

element("open").addEventListener("click", () => chrome.tabs.create({ url: "http://localhost:3000/#audit" }));
element("lab").addEventListener("click", () => chrome.tabs.create({ url: "http://localhost:3000/playground" }));
element("clear").addEventListener("click", () => {
  chrome.runtime.sendMessage({ type: "CLEAR_AUDITS" }, () => renderAudit(null));
});
