"use client";

import Image from "next/image";
import Link from "next/link";
import { useEffect, useMemo, useState } from "react";

type EventItem = {
  id: string;
  timestamp?: number;
  time: string;
  type: "navigation" | "detection" | "mitigation";
  title: string;
  detail: string;
  severity: "info" | "high";
  scenario?: string;
  rule?: string;
  reason?: string;
  mapping?: string[];
  outcome?: string;
};

type CaseRecord = {
  id: string;
  scenario: string;
  outcome: string;
  closedAt: number;
  events: EventItem[];
};

type AuditFinding = {
  id: string;
  rule: string;
  title: string;
  severity: "high" | "medium" | "low" | "info";
  confidence?: "confirmed" | "review";
  category: string;
  summary: string;
  attack?: string;
  impact?: string;
  evidence: string;
  fix: string;
  code: string;
  verification?: string;
  mapping: string[];
};

type SiteAudit = {
  id: string;
  schema: string;
  title: string;
  url: string;
  origin: string;
  createdAt: number;
  durationMs: number;
  checks: number;
  score?: number | null;
  grade?: string | null;
  mode?: string;
  status: string;
  summary?: { high: number; medium: number; low: number; info: number };
  coverage?: { status: string; percent?: number; headersInspected?: boolean; passive?: boolean };
  findings: AuditFinding[];
  privacy: string;
  limitations?: string[];
};

const demoEvents: EventItem[] = [
  { id: "1", timestamp: 1000, time: "10:31:02", type: "navigation", title: "Navigation requested", detail: "localhost:4000/collect", severity: "info", scenario: "Token exposure", rule: "URL-TOKEN-001", reason: "A protected parameter appeared in a navigation URL.", mapping: ["OWASP A02:2025", "CWE-598"], outcome: "Contained" },
  { id: "2", timestamp: 1008, time: "10:31:02", type: "detection", title: "Sensitive token found", detail: "session_token=****7A21", severity: "high", scenario: "Token exposure", rule: "URL-TOKEN-001", reason: "A protected parameter appeared in a navigation URL.", mapping: ["OWASP A02:2025", "CWE-598"], outcome: "Contained" },
  { id: "3", timestamp: 1011, time: "10:31:02", type: "detection", title: "Rule matched", detail: "URL-TOKEN-001", severity: "high", scenario: "Token exposure", rule: "URL-TOKEN-001", reason: "A protected parameter appeared in a navigation URL.", mapping: ["OWASP A02:2025", "CWE-598"], outcome: "Contained" },
  { id: "4", timestamp: 1014, time: "10:31:02", type: "mitigation", title: "Navigation contained", detail: "The token did not leave the test page", severity: "high", scenario: "Token exposure", rule: "URL-TOKEN-001", reason: "The extension prevented the navigation before transmission.", mapping: ["OWASP A02:2025", "CWE-598"], outcome: "Contained" },
];

const caseNumber: Record<string, string> = {
  "Token exposure": "001",
  Formjacking: "002",
  "XSS data flow": "003",
  Clickjacking: "004",
  "CORS policy review": "005",
  "Open redirect": "006",
};

const escapeHtml = (value: string) => value.replace(/[&<>'"]/g, (char) => ({
  "&": "&amp;", "<": "&lt;", ">": "&gt;", "'": "&#39;", '"': "&quot;",
})[char]!);
const safeName = (value: string) => value.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");

export default function Home() {
  const [audit, setAudit] = useState<SiteAudit | null>(null);
  const [auditHistory, setAuditHistory] = useState<SiteAudit[]>([]);
  const [auditSelected, setAuditSelected] = useState(0);
  const [events, setEvents] = useState<EventItem[]>([]);
  const [history, setHistory] = useState<CaseRecord[]>([]);
  const [caseSelected, setCaseSelected] = useState(0);
  const [connected, setConnected] = useState(false);
  const [connectionChecked, setConnectionChecked] = useState(false);
  const [copiedRule, setCopiedRule] = useState("");

  useEffect(() => {
    const listener = (event: MessageEvent) => {
      if (event.source !== window || event.origin !== window.location.origin || event.data?.source !== "traceglass-extension") return;
      setConnected(true);
      setConnectionChecked(true);
      if (event.data.type === "TRACEGLASS_AUDIT") {
        setAudit(event.data.audit ?? null);
        setAuditSelected(0);
      }
      if (event.data.type === "TRACEGLASS_AUDIT_HISTORY") setAuditHistory(event.data.auditHistory ?? []);
      if (event.data.type === "TRACEGLASS_EVENTS") {
        const nextEvents = event.data.events ?? [];
        setEvents(nextEvents);
        setCaseSelected(Math.max(0, nextEvents.length - 1));
      }
      if (event.data.type === "TRACEGLASS_HISTORY") setHistory(event.data.history ?? []);
    };
    const send = (type: string) => window.postMessage({ source: "traceglass-dashboard", type }, window.location.origin);
    const ping = () => send("TRACEGLASS_PING");
    window.addEventListener("message", listener);
    ping();
    send("TRACEGLASS_GET_LATEST_AUDIT");
    send("TRACEGLASS_GET_AUDIT_HISTORY");
    send("TRACEGLASS_GET_EVENTS");
    send("TRACEGLASS_GET_HISTORY");
    const pingTimer = window.setInterval(ping, 500);
    const checkedTimer = window.setTimeout(() => setConnectionChecked(true), 1600);
    return () => {
      window.clearInterval(pingTimer);
      window.clearTimeout(checkedTimer);
      window.removeEventListener("message", listener);
    };
  }, []);

  const activeFinding = audit?.findings[auditSelected];
  const auditMetrics = useMemo(() => ({
    high: audit?.findings.filter((finding) => finding.severity === "high").length ?? 0,
    medium: audit?.findings.filter((finding) => finding.severity === "medium").length ?? 0,
    low: audit?.findings.filter((finding) => finding.severity === "low").length ?? 0,
    info: audit?.findings.filter((finding) => finding.severity === "info").length ?? 0,
  }), [audit]);

  const previousAudit = useMemo(() => auditHistory.find((item) =>
    item.id !== audit?.id && item.origin === audit?.origin && typeof item.score === "number"
  ), [audit, auditHistory]);
  const scoreChange = typeof audit?.score === "number" && typeof previousAudit?.score === "number"
    ? audit.score - previousAudit.score
    : null;

  const activeEvent = events[caseSelected] ?? events.at(-1);
  const scenario = events[0]?.scenario ?? "No active event";
  const status = events.at(-1)?.outcome ?? (events.length ? "Observed" : "Ready");
  const caseId = `CASE ${caseNumber[scenario] ?? "000"}`;
  const caseMetrics = useMemo(() => {
    const first = events[0]?.timestamp;
    const last = events.at(-1)?.timestamp;
    return {
      rules: events.filter((event) => event.title === "Rule matched").length,
      responses: events.filter((event) => event.type === "mitigation").length,
      latency: first && last ? Math.max(0, last - first) : 0,
    };
  }, [events]);

  const download = (content: string, type: string, name: string) => {
    const url = URL.createObjectURL(new Blob([content], { type }));
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = name;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  const exportAudit = () => {
    if (!audit) return;
    download(JSON.stringify(audit, null, 2), "application/json", `traceglass-audit-${safeName(audit.origin)}.json`);
  };

  const exportCase = () => {
    if (!events.length) return;
    const rows = events.map((event, index) => `<tr><td>${index + 1}</td><td>${escapeHtml(event.time)}</td><td>${escapeHtml(event.title)}</td><td>${escapeHtml(event.detail)}</td></tr>`).join("");
    download(`<!doctype html><html><head><meta charset="utf-8"><title>${escapeHtml(caseId)} - Traceglass</title><style>body{max-width:900px;margin:60px auto;padding:0 30px;color:#17191d;font:15px Arial,sans-serif}header{border-bottom:2px solid #17191d;padding-bottom:24px}h1{font-size:42px}table{width:100%;border-collapse:collapse;margin-top:35px}td,th{padding:14px 8px;border-bottom:1px solid #ddd;text-align:left}footer{margin-top:50px;color:#6d6e72}</style></head><body><header><small>TRACEGLASS / ${escapeHtml(caseId)}</small><h1>${escapeHtml(scenario)}</h1><strong>${escapeHtml(status)}</strong></header><table><thead><tr><th>#</th><th>Time</th><th>Event</th><th>Evidence</th></tr></thead><tbody>${rows}</tbody></table><footer>Local-only security evidence. No secrets included.</footer></body></html>`, "text/html", `traceglass-${safeName(scenario)}.html`);
  };

  const clearAudits = () => {
    setAudit(null);
    setAuditHistory([]);
    setAuditSelected(0);
    window.postMessage({ source: "traceglass-dashboard", type: "TRACEGLASS_CLEAR_AUDITS" }, window.location.origin);
  };

  const clearCase = () => {
    setEvents([]);
    setCaseSelected(0);
    window.postMessage({ source: "traceglass-dashboard", type: "TRACEGLASS_CLEAR_EVENTS" }, window.location.origin);
  };

  const restoreCase = (id: string) => {
    window.postMessage({ source: "traceglass-dashboard", type: "TRACEGLASS_RESTORE_CASE", id }, window.location.origin);
    document.getElementById("live")?.scrollIntoView({ behavior: "smooth" });
  };

  const selectFinding = (index: number) => {
    setAuditSelected(index);
    window.requestAnimationFrame(() => document.getElementById("active-finding-title")?.focus({ preventScroll: true }));
  };

  const copyFix = async () => {
    if (!activeFinding) return;
    const text = `${activeFinding.fix}\n\n${activeFinding.code}\n\nVerify: ${activeFinding.verification ?? "Reload the safer implementation and audit again."}`;
    try {
      await navigator.clipboard.writeText(text);
      setCopiedRule(activeFinding.rule);
      window.setTimeout(() => setCopiedRule(""), 1800);
    } catch {
      setCopiedRule("");
    }
  };

  return <main>
    <header className="topbar">
      <Link className="brand" href="/"><Image src="/traceglass-mark.png" width={28} height={28} alt=""/><b>TRACEGLASS</b></Link>
      <nav aria-label="Primary navigation"><a className="active" href="#audit">Site audit</a><a href="#live">Local test guard</a><Link href="/playground">Practice target</Link><Link href="/lab">Test bench</Link><Link href="/privacy">Privacy</Link></nav>
      <div role="status" aria-live="polite" className={`recording ${connectionChecked && !connected ? "offline" : ""}`}><span/>{connected ? "Extension connected" : connectionChecked ? "Extension not connected" : "Checking extension"}</div>
    </header>

    {connectionChecked && !connected && <section className="extension-warning"><strong>Extension not connected</strong><p>Open <code>chrome://extensions</code>, enable Developer mode, remove any older Traceglass copy, then choose <b>Load unpacked</b> and select <code>C:\Users\chakr\OneDrive\文档\ITA14\extension</code>. Click the extension&apos;s reload button, return to this tab, and refresh.</p></section>}

    <section className="audit-head" id="audit">
      <div><p className="eyebrow">PERMISSION-ON-CLICK WEBSITE REVIEW / STUDENT BUILD MODE</p><h1>Secure the site you&apos;re building.</h1><p className="audit-subtitle">Run a passive review on a website you own or may assess. Traceglass shows what it found, how an attacker could abuse it, what could happen, how to fix it, and exactly how to verify the change.</p></div>
      <div className={`audit-outcome ${audit?.status === "Action required" ? "danger" : ""}`}><span>Latest review</span>{audit?.status ?? "Not run"}</div>
    </section>

    <section className="audit-metrics">
      <div><span>Browser preflight</span><strong>{typeof audit?.score === "number" ? `${audit.score}/100${audit.grade ? ` · ${audit.grade}` : ""}` : audit ? "Not rated" : "Not tested"}</strong></div>
      <div><span>High risk</span><strong className={auditMetrics.high ? "metric-danger" : ""}>{auditMetrics.high}</strong></div>
      <div><span>Needs review</span><strong>{auditMetrics.medium}</strong></div>
      <div><span>Low risk</span><strong>{auditMetrics.low}</strong></div>
      <div><span>Coverage</span><strong>{audit?.coverage?.status ?? "--"}</strong></div>
    </section>

    {!audit ? <section className="audit-empty">
      <div><span>01</span><b>Open an authorized site</b><p>Use your localhost project or a deployed HTTP/HTTPS website you may assess.</p></div>
      <div><span>02</span><b>Run Traceglass</b><p>Select the extension and choose <em>Audit this page</em>.</p></div>
      <div><span>03</span><b>Fix and retest</b><p>Apply the recommended change, reload the page, and audit again.</p></div>
    </section> : <>
      <section className="audit-context"><div><span>Audited page</span><strong>{audit.url}</strong><small>{audit.mode ?? "Passive browser review"} · {new Date(audit.createdAt).toLocaleString()}</small></div><div><span>Privacy</span><p>{audit.privacy}</p></div><div><span>Comparison</span><p>{scoreChange === null ? "Run another audit after a fix to compare results." : scoreChange > 0 ? `Improved by ${scoreChange} points since the previous review.` : scoreChange < 0 ? `Dropped by ${Math.abs(scoreChange)} points since the previous review.` : "No score change since the previous review."}</p></div></section>
      {audit.findings.length ? <section className="audit-workspace">
        <aside className="finding-list"><div className="section-label">Findings / {String(audit.findings.length).padStart(2, "0")}</div>{audit.findings.map((finding, index) => <button type="button" aria-pressed={auditSelected === index} aria-controls="finding-detail" className={auditSelected === index ? "finding active" : "finding"} key={finding.id} onClick={() => selectFinding(index)}><span>{String(index + 1).padStart(2, "0")}</span><span><strong>{finding.title}</strong><small>{finding.category} · {finding.confidence === "review" ? "confirm manually" : "confirmed signal"}</small></span><b className={`severity ${finding.severity}`}>{finding.severity}</b></button>)}</aside>
        <article className="finding-detail" id="finding-detail">{activeFinding && <><div className="inspection-top"><div className="section-label">Actionable finding / {activeFinding.rule}</div><div className="finding-badges"><span className="confidence">{activeFinding.confidence === "review" ? "Needs confirmation" : "Confirmed signal"}</span><span className={`severity ${activeFinding.severity}`}>{activeFinding.severity}</span></div></div><h2 id="active-finding-title" tabIndex={-1}>{activeFinding.title}</h2><p className="finding-summary">{activeFinding.summary}</p><div className="attack-block"><span>How an attacker could use this</span><p>{activeFinding.attack ?? "Review whether untrusted input or an external actor can reach this condition."}</p></div><div className="impact-block"><span>What could happen</span><p>{activeFinding.impact ?? "The practical impact depends on the affected data and feature."}</p></div><div className="finding-block"><span>What Traceglass observed</span><p>{activeFinding.evidence}</p></div><div className="fix-block"><span>How to secure it</span><p>{activeFinding.fix}</p><code>{activeFinding.code}</code><button type="button" onClick={copyFix}>{copiedRule === activeFinding.rule ? "Copied" : "Copy fix example"}</button></div><div className="verify-block"><span>Verify the fix</span><p>{activeFinding.verification ?? "Reload the safer implementation and audit again. This finding should disappear."}</p></div><div className="mapping">{activeFinding.mapping.map((item) => <code key={item}>{item}</code>)}<code>{activeFinding.rule}</code></div></>}</article>
      </section> : <section className="audit-pass"><Image src="/traceglass-mark.png" width={56} height={56} alt=""/><div><strong>No findings in this quick review</strong><p>Traceglass did not identify the browser-side risks it checks. This is not a guarantee that the entire application is secure.</p></div></section>}
      <section className="audit-limitations"><div><div className="section-label">Scope and limitations</div><ul>{(audit.limitations ?? ["Passive browser-side review only; backend and business logic require separate testing."]).map((item) => <li key={item}>{item}</li>)}</ul></div><aside><span>Retest workflow</span><strong>Fix → reload → audit again</strong><p>A resolved finding should disappear only after the safer implementation reaches the browser.</p></aside></section>
    </>}

    <section className="audit-actions"><button type="button" className="text-button" onClick={clearAudits} disabled={!audit}>Clear audits</button><div className="action-group"><Link className="secondary" href="/playground">Open practice target</Link><Link className="secondary" href="/lab">Open test bench</Link><button type="button" className="primary" onClick={exportAudit} disabled={!audit}>Export sanitized JSON</button></div></section>

    {auditHistory.length > 1 && <section className="audit-history"><div className="section-label">Previous audits</div>{auditHistory.slice(1, 6).map((item) => <button key={item.id} type="button" onClick={() => { setAudit(item); setAuditSelected(0); document.getElementById("audit")?.scrollIntoView({ behavior: "smooth" }); }}><span>{new Date(item.createdAt).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}</span><strong>{item.origin}</strong><small>{item.findings.length} findings</small><b>{item.status}</b></button>)}</section>}

    <section className="live-section" id="live">
      <div className="live-intro"><p className="eyebrow">CONTROLLED LOCAL TEST GUARD / {caseId}</p><h2>See what the local guard stopped.</h2><p>Passive audit mode never exploits or changes the reviewed website. This separate guard runs only in the included localhost practice pages and records controlled synthetic actions.</p></div>
      <div className={`outcome ${status.toLowerCase()}`}><span>Latest outcome</span>{status}</div>
    </section>
    <section className="case-metrics"><div><span>Events</span><strong>{String(events.length).padStart(2, "0")}</strong></div><div><span>Confirmed rules</span><strong>{caseMetrics.rules}</strong></div><div><span>Responses</span><strong>{caseMetrics.responses}</strong></div><div><span>Pipeline latency</span><strong>{caseMetrics.latency} ms</strong></div></section>
    <section className="timeline">{["Action", "Signal", "Rule", "Response"].map((label, index) => <div className={events.length > index ? "step reached" : "step"} key={label}><span className="step-dot">{String(index + 1).padStart(2, "0")}</span><strong>{label}</strong></div>)}</section>
    <section className="workspace"><aside className="evidence-list"><div className="section-label">Evidence / {String(events.length).padStart(2, "0")}</div>{events.length === 0 ? <p className="empty">No live event recorded. Use the test bench to verify a protection rule.</p> : events.map((event, index) => <button type="button" aria-pressed={caseSelected === index} className={caseSelected === index ? "evidence active" : "evidence"} key={event.id} onClick={() => setCaseSelected(index)}><span>{String(index + 1).padStart(2, "0")}</span><span><strong>{event.title}</strong><small>{event.time}</small></span></button>)}</aside><article className="inspection"><div className="inspection-top"><div className="section-label">Event detail {activeEvent && `/ ${String(caseSelected + 1).padStart(2, "0")}`}</div>{activeEvent && <span className={activeEvent.severity === "high" ? "signal high" : "signal"}>{activeEvent.severity === "high" ? "Confirmed" : "Observed"}</span>}</div>{activeEvent ? <><h2>{activeEvent.title}</h2><p className="lead">{activeEvent.detail}</p><div className="fact-grid"><div><span>Rule</span><code>{activeEvent.rule}</code></div><div><span>Scope</span><code>local site</code></div><div><span>Confidence</span><strong>{activeEvent.severity === "high" ? "Confirmed" : "Observed"}</strong></div><div><span>Response</span><strong>{activeEvent.outcome}</strong></div></div><div className="reason"><span>Why it triggered</span><p>{activeEvent.reason}</p><div className="mapping">{activeEvent.mapping?.map((item) => <code key={item}>{item}</code>)}</div></div></> : <div className="blank-state"><Image src="/traceglass-mark.png" width={72} height={72} alt=""/><h2>Live guard ready</h2><p>Use the controlled test bench to create evidence without attacking a real system.</p></div>}</article></section>

    {history.length > 0 && <section className="history"><div className="history-head"><div className="section-label">Recent protection events</div><button type="button" className="text-button" onClick={() => { setHistory([]); window.postMessage({ source: "traceglass-dashboard", type: "TRACEGLASS_CLEAR_HISTORY" }, window.location.origin); }}>Clear history</button></div>{history.map((item, index) => <button type="button" className="history-row" key={item.id} onClick={() => restoreCase(item.id)}><span>{String(index + 1).padStart(2, "0")}</span><strong>{item.scenario}</strong><small>{item.events.length} events · {new Date(item.closedAt).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}</small><b>{item.outcome}</b></button>)}</section>}
    <footer className="actions"><button type="button" className="text-button" onClick={clearCase}>Clear live case</button><div className="action-group">{!connected && <button type="button" className="secondary" onClick={() => { setEvents(demoEvents); setCaseSelected(3); }}>Load preview</button>}<Link className="secondary" href="/lab">Test protections</Link><button type="button" className="primary" onClick={exportCase} disabled={!events.length}>Export case</button></div></footer>
  </main>;
}
