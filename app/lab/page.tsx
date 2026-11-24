"use client";

import Image from "next/image";
import Link from "next/link";
import { useEffect, useState, useSyncExternalStore } from "react";

const subscribeToBrowser = () => () => {};
const getLocalSnapshot = () => ["http://localhost:3000", "http://127.0.0.1:3000"].includes(window.location.origin);
const getServerSnapshot = () => false;

const scenarioCopy = {
  baseline: {
    attempted: "Open a normal local page with no protected value or outside destination.",
    detected: "No risky signal. This is what safe traffic looks like.",
    response: "Allowed normally. A baseline does not create an incident case.",
    status: "Allowed",
    savesCase: false,
  },
  token: {
    attempted: "Navigate to another origin with a synthetic session token in the URL.",
    detected: "A protected URL parameter before the browser could navigate.",
    response: "Navigation was cancelled, nothing reached the receiver, and four evidence events were saved.",
    status: "Contained",
    savesCase: true,
  },
  form: {
    attempted: "Submit a synthetic card number to a different origin.",
    detected: "A protected form field and a cross-origin form destination.",
    response: "Submission was cancelled before any form value left the page.",
    status: "Contained",
    savesCase: true,
  },
  xss: {
    attempted: "Let page script send a synthetic token to the local receiver.",
    detected: "A protected value inside a cross-origin script request.",
    response: "The request was rejected with a browser SecurityError, so the token was not transmitted.",
    status: "Contained",
    savesCase: true,
  },
  frame: {
    attempted: "Load a protected account page inside another page's frame.",
    detected: "The protected page was running inside an unexpected frame.",
    response: "The framed content was concealed and the frame evidence was saved.",
    status: "Contained",
    savesCase: true,
  },
  cors: {
    attempted: "Read a demo API response that deliberately allows every website.",
    detected: "The response header Access-Control-Allow-Origin is set to *.",
    response: "Observed, not blocked. Wildcard CORS is valid for deliberately public data; sensitive endpoints need an explicit allowlist.",
    status: "Review intent",
    savesCase: true,
  },
  redirect: {
    attempted: "Follow a redirect parameter that points to a different origin.",
    detected: "The redirect destination does not match the application origin.",
    response: "Navigation was cancelled and the browser stayed on the lab page.",
    status: "Contained",
    savesCase: true,
  },
} as const;

type ScenarioKey = keyof typeof scenarioCopy;
type RunFeedback = {
  key: ScenarioKey;
  state: "running" | "complete";
  rule?: string;
};

const scenarioNames: Record<string, ScenarioKey> = {
  "Token exposure": "token",
  Formjacking: "form",
  "XSS data flow": "xss",
  Clickjacking: "frame",
  "CORS policy review": "cors",
  "Open redirect": "redirect",
};

export default function Lab() {
  const [frameRun, setFrameRun] = useState(0);
  const [extensionReady, setExtensionReady] = useState(false);
  const [checked, setChecked] = useState(false);
  const [feedback, setFeedback] = useState<RunFeedback | null>(null);
  const local = useSyncExternalStore(subscribeToBrowser, getLocalSnapshot, getServerSnapshot);

  useEffect(() => {
    const listener = (event: MessageEvent) => {
      if (event.source !== window || event.origin !== window.location.origin || event.data?.source !== "traceglass-extension") return;
      setExtensionReady(true);
      setChecked(true);

      if (event.data.type !== "TRACEGLASS_EVENTS" || !Array.isArray(event.data.events)) return;
      const events = event.data.events;
      const latest = events.at(-1);
      const key = scenarioNames[events[0]?.scenario];
      if (!key || !latest) return;
      setFeedback({
        key,
        state: latest.type === "mitigation" ? "complete" : "running",
        rule: latest.rule,
      });
    };

    const ping = () => window.postMessage(
      { source: "traceglass-dashboard", type: "TRACEGLASS_PING" },
      window.location.origin,
    );
    window.addEventListener("message", listener);
    ping();
    const pingTimer = window.setInterval(ping, 500);
    const checkedTimer = window.setTimeout(() => setChecked(true), 1600);
    return () => {
      window.clearInterval(pingTimer);
      window.clearTimeout(checkedTimer);
      window.removeEventListener("message", listener);
    };
  }, []);

  const guard = (event?: { preventDefault: () => void }) => {
    if (!local) {
      event?.preventDefault();
      document.getElementById("extension-warning")?.scrollIntoView({ behavior: "smooth", block: "center" });
      return false;
    }
    if (extensionReady) return true;
    event?.preventDefault();
    setChecked(true);
    document.getElementById("extension-warning")?.scrollIntoView({
      behavior: "smooth",
      block: "center",
    });
    return false;
  };

  const startRun = (key: ScenarioKey, event?: { preventDefault: () => void }) => {
    if (!guard(event)) return false;
    setFeedback({ key, state: "running" });
    return true;
  };

  const runXss = () => {
    if (startRun("xss")) {
      void fetch("http://localhost:4000/collect?session_token=TRACEGLASS-XSS-8B42").catch(() => undefined);
    }
  };

  const runCors = () => {
    if (startRun("cors")) {
      void fetch("http://localhost:4000/cors-data").catch(() => undefined);
    }
  };

  const renderFeedback = (key: ScenarioKey) => {
    if (feedback?.key !== key) return null;
    const copy = scenarioCopy[key];
    const complete = feedback.state === "complete";

    return <div className={`scenario-feedback ${complete ? "complete" : "running"}`} aria-live="polite">
      <div className="feedback-head">
        <strong>{complete ? copy.status : "Traceglass is inspecting…"}</strong>
        {feedback.rule && <code>{feedback.rule}</code>}
      </div>
      <ol>
        <li><b>You tried</b><p>{copy.attempted}</p></li>
        <li><b>Traceglass detected</b><p>{complete ? copy.detected : "Checking the action against the lab rules."}</p></li>
        <li><b>Result</b><p>{complete ? copy.response : "Waiting for the final response event."}</p></li>
      </ol>
      {complete && copy.savesCase && <p className="feedback-report">Open Traceglass and choose <b>Open full report</b> to inspect stored evidence securely.</p>}
    </div>;
  };

  return <main>
    <header className="topbar">
      <Link className="brand" href="/"><Image src="/traceglass-mark.png" width={28} height={28} alt=""/><b>TRACEGLASS</b></Link>
      <nav><Link href="/">Security dashboard</Link><Link href="/playground">Practice target</Link><Link className="active" href="/lab">Test bench</Link></nav>
      <div role="status" aria-live="polite" className={`recording ${checked && !extensionReady ? "offline" : ""}`}><span/>{extensionReady ? "Extension connected" : checked ? "Extension not connected" : "Checking extension"}</div>
    </header>

    {!local ? <section className="extension-warning" id="extension-warning"><strong>Local practice only</strong><p>Start Traceglass locally and open <code>http://localhost:3000/lab</code>. The hosted copy never runs controlled security actions.</p></section> : checked && !extensionReady && <section className="extension-warning" id="extension-warning"><strong>Extension not connected</strong><p>Open chrome://extensions, reload Traceglass, then refresh this page.</p></section>}

    <section className="lab-intro">
      <p className="eyebrow">PRODUCT TEST BENCH / 06 SAFE SCENARIOS</p>
      <h1>Verify protections safely.</h1>
      <p>This page is the test harness, not the product. Use it to prove that Traceglass detects and contains risky browser behaviour before you test your own localhost website.</p>
    </section>

    <section className="lab-guide" aria-label="How the lab works">
      <div><span>01</span><b>Trigger a safe scenario</b><p>Every value and destination is synthetic.</p></div>
      <div><span>02</span><b>Verify the response</b><p>Confirm what was detected and whether it was blocked.</p></div>
      <div><span>03</span><b>Inspect evidence</b><p>Return to the dashboard for the saved event trail.</p></div>
    </section>

    <section className="lab-tests scenarios">
      <article>
        <div className="test-index">00</div><span>BASELINE</span><h2>Normal navigation</h2>
        <p>A safe comparison with no protected value or outside destination.</p>
        <button className="secondary" type="button" onClick={() => setFeedback({ key: "baseline", state: "complete" })}>Show safe baseline</button>
        {renderFeedback("baseline")}
      </article>

      <article className="risky">
        <div className="test-index">01</div><span>TOKEN EXPOSURE</span><h2>Token in URL</h2>
        <p>Try to place a synthetic session token in a cross-origin URL.</p>
        <a className="primary" aria-disabled={!local} href={local ? "http://localhost:4000/collect?session_token=TRACEGLASS-DEMO-7A21" : "#local-only"} onClick={(event) => startRun("token", event)}>Try unsafe navigation</a>
        {renderFeedback("token")}
      </article>

      <article className="risky">
        <div className="test-index">02</div><span>FORMJACKING</span><h2>Cross-origin form</h2>
        <p>Try to submit a synthetic card number to another origin.</p>
        <form action={local ? "http://localhost:4000/collect" : "/lab#local-only"} method="post" onSubmit={(event) => { startRun("form", event); }}>
          <input name="cardNumber" value="4111 1111 1111 1111" readOnly data-traceglass-sensitive aria-label="Synthetic card number"/>
          <button className="primary" type="submit" disabled={!local}>Try unsafe submit</button>
        </form>
        {renderFeedback("form")}
      </article>

      <article className="risky">
        <div className="test-index">03</div><span>XSS DATA FLOW</span><h2>Script exfiltration</h2>
        <p>Try to send a synthetic token from page script to another origin.</p>
        <button type="button" className="primary" onClick={runXss} disabled={!local}>Try script request</button>
        {renderFeedback("xss")}
      </article>

      <article className="risky">
        <div className="test-index">04</div><span>CLICKJACKING</span><h2>Unexpected frame</h2>
        <p>Try to embed a protected account page inside this page.</p>
        <button type="button" className="primary" onClick={() => { if (startRun("frame")) setFrameRun((value) => value + 1); }} disabled={!local}>Load framed page</button>
        {frameRun > 0 && <iframe
          key={frameRun}
          className="test-frame"
          src={`/frame-target?run=${frameRun}`}
          title="Controlled clickjacking target"
          onLoad={() => window.setTimeout(() => setFeedback({
            key: "frame",
            state: "complete",
            rule: "FRAME-CONTEXT-001",
          }), 100)}
        />}
        {renderFeedback("frame")}
      </article>

      <article className="risky cors-scenario">
        <div className="test-index">05</div><span>CORS / POLICY REVIEW</span><h2>Wildcard origin</h2>
        <p>The demo API is deliberately public. Traceglass observes the wildcard so the developer can confirm that public access is intentional.</p>
        <button type="button" className="primary" onClick={runCors} disabled={!local}>Inspect API response</button>
        {renderFeedback("cors")}
      </article>

      <article className="risky">
        <div className="test-index">06</div><span>OPEN REDIRECT</span><h2>Untrusted redirect</h2>
        <p>Try to follow a redirect parameter that points outside this application.</p>
        <Link className="primary" aria-disabled={!local} href={local ? "/lab?redirect=http://localhost:4000/collect" : "#local-only"} onClick={(event) => startRun("redirect", event)}>Try unsafe redirect</Link>
        {renderFeedback("redirect")}
      </article>
    </section>

    <p className="lab-note">Authorized localhost testing only. Use Traceglass only on websites you own or have permission to assess. All test-bench values are synthetic.</p>
  </main>;
}
