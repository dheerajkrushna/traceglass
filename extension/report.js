const AUDIT_HISTORY = "traceglass_audit_history";
const HOSTED_DASHBOARD = "https://traceglass-student-security.simplebroth2.chatgpt.site/#audit";
let audit = null;
let selected = 0;

const byId = (id) => document.getElementById(id);
const setText = (id, value) => { byId(id).textContent = value ?? ""; };

function formatTime(value) {
  return new Date(value).toLocaleString([], {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function createFindingButton(item, index) {
  const button = document.createElement("button");
  button.type = "button";
  button.className = index === selected ? "finding active" : "finding";
  button.setAttribute("aria-pressed", String(index === selected));
  button.setAttribute("aria-controls", "finding-detail");

  const number = document.createElement("span");
  number.textContent = String(index + 1).padStart(2, "0");
  const label = document.createElement("span");
  const title = document.createElement("strong");
  title.textContent = item.title;
  const category = document.createElement("small");
  category.textContent = `${item.category} · ${item.confidence || "confirmed"}`;
  label.append(title, category);
  const severity = document.createElement("em");
  severity.className = item.severity;
  severity.textContent = item.severity;
  button.append(number, label, severity);
  button.addEventListener("click", () => {
    selected = index;
    renderFindingList();
    renderFinding(item, true);
  });
  return button;
}

function renderFindingList() {
  const list = byId("finding-list");
  list.replaceChildren(...audit.findings.map(createFindingButton));
}

function renderFinding(item, focus = false) {
  byId("pass").hidden = true;
  byId("finding-detail").hidden = false;
  setText("category", `${item.category} / ${item.rule}`);
  setText("confidence", item.confidence === "review" ? "Needs confirmation" : "Confirmed signal");
  setText("severity", item.severity);
  setText("finding-title", item.title);
  setText("summary", item.summary);
  setText("attack", item.attack || "Review how untrusted input or an external actor could reach this condition.");
  setText("impact", item.impact || "The practical impact depends on the affected data and feature.");
  setText("evidence", item.evidence);
  setText("fix", item.fix);
  setText("code", item.code);
  setText("verification", item.verification || "Reload the safer implementation and audit again. This finding should disappear.");
  const mapping = byId("mapping");
  mapping.replaceChildren(...[...(item.mapping || []), item.rule].map((value) => {
    const code = document.createElement("code");
    code.textContent = value;
    return code;
  }));
  if (focus) byId("finding-title").focus({ preventScroll: true });
}

function renderReport(nextAudit) {
  audit = {
    ...nextAudit,
    findings: Array.isArray(nextAudit?.findings) ? nextAudit.findings : [],
    limitations: Array.isArray(nextAudit?.limitations) ? nextAudit.limitations : [],
  };
  byId("empty").hidden = true;
  byId("report").hidden = false;
  setText("mode", `${audit.mode || "Passive browser review"} / ${audit.status}`);
  setText("title", audit.title || "Security report");
  setText("url", audit.url);
  setText("score", typeof audit.score === "number" ? `${audit.score}/100` : "--");
  setText("grade", audit.grade ? `Grade ${audit.grade}` : "Not rated");
  setText("coverage", `${audit.coverage?.status || "Unknown"} coverage · ${audit.coverage?.percent ?? "--"}%`);
  const counts = audit.summary || {
    high: audit.findings.filter((item) => item.severity === "high").length,
    medium: audit.findings.filter((item) => item.severity === "medium").length,
    low: audit.findings.filter((item) => item.severity === "low").length,
  };
  setText("high", counts.high || 0);
  setText("medium", counts.medium || 0);
  setText("low", counts.low || 0);
  setText("checks", audit.checks || "--");
  setText("audited", formatTime(audit.createdAt));
  setText("privacy", audit.privacy);
  setText("finding-count", `Findings / ${String(audit.findings.length).padStart(2, "0")}`);

  const limitations = byId("limitations");
  limitations.replaceChildren(...(audit.limitations || ["This browser-side review is not a complete penetration test."]).map((value) => {
    const item = document.createElement("li");
    item.textContent = value;
    return item;
  }));

  if (audit.findings.length) {
    selected = Math.min(selected, audit.findings.length - 1);
    renderFindingList();
    renderFinding(audit.findings[selected]);
  } else {
    byId("finding-list").replaceChildren();
    byId("finding-detail").hidden = true;
    byId("pass").hidden = false;
  }
}

const requestedId = new URLSearchParams(location.search).get("audit");
chrome.storage.local.get({ [AUDIT_HISTORY]: [] }, (data) => {
  const history = Array.isArray(data[AUDIT_HISTORY]) ? data[AUDIT_HISTORY] : [];
  const selectedAudit = history.find((item) => item.id === requestedId) || history[0] || null;
  if (selectedAudit) renderReport(selectedAudit);
  else byId("empty").hidden = false;
});

byId("copy").addEventListener("click", async () => {
  const item = audit?.findings[selected];
  if (!item) return;
  try {
    await navigator.clipboard.writeText(`${item.fix}\n\n${item.code}\n\nVerify: ${item.verification || "Audit again."}`);
    byId("copy").textContent = "Copied";
  } catch {
    byId("copy").textContent = "Copy unavailable";
  }
});

byId("export").addEventListener("click", () => {
  if (!audit) return;
  const url = URL.createObjectURL(new Blob([JSON.stringify(audit, null, 2)], { type: "application/json" }));
  const anchor = document.createElement("a");
  anchor.href = url;
  const reportName = String(audit.origin || "security-report").replace(/[^a-z0-9]+/gi, "-").replace(/^-|-$/g, "").toLowerCase();
  anchor.download = `traceglass-${reportName || "security-report"}.json`;
  anchor.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});

byId("clear").addEventListener("click", () => {
  chrome.runtime.sendMessage({ type: "CLEAR_AUDITS" }, () => location.reload());
});
byId("dashboard").addEventListener("click", () => chrome.tabs.create({ url: HOSTED_DASHBOARD }));
