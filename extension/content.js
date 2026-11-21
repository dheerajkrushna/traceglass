const protectedKeys = ["session_token", "access_token", "auth_token", "jwt"];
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

function publish(type, payload = {}) {
  window.postMessage({ source: "traceglass-extension", type, ...payload }, "*");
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
  root.innerHTML = `<style>*{box-sizing:border-box}.notice{width:300px;background:#17191d;color:#f4f1ea;border-left:4px solid ${accent};padding:17px 18px;font:13px Segoe UI,Arial,sans-serif;box-shadow:0 14px 40px rgba(0,0,0,.24)}small{display:block;color:#a9aaa9;font:9px Consolas,monospace;letter-spacing:.09em;margin-bottom:10px}strong{display:block;font-size:15px;margin-bottom:6px}code{color:#d8d4cb;font-size:10px}</style><div class="notice"><small>TRACEGLASS / ${outcome.toUpperCase()}</small><strong>${scenario}</strong><code>${rule}</code></div>`;
  (document.body ?? document.documentElement).appendChild(host);
  setTimeout(() => host.remove(), 4500);
}

function auditFinding(rule, title, severity, category, summary, evidence, fix, code, mapping) {
  return {
    id: crypto.randomUUID(),
    rule,
    title,
    severity,
    category,
    summary,
    evidence,
    fix,
    code,
    mapping,
  };
}

function fieldCategory(field) {
  const label = `${field.type || ""} ${field.name || ""} ${field.autocomplete || ""}`.toLowerCase();
  if (label.includes("password")) return "password";
  if (/card|cc-|payment/.test(label)) return "payment field";
  if (/token|secret|auth/.test(label)) return "authentication field";
  return "marked sensitive field";
}

function externalRedirectTarget(anchor) {
  try {
    const url = new URL(anchor.href, location.href);
    for (const key of ["redirect", "redirect_uri", "return", "returnTo", "next", "url", "continue"]) {
      const raw = url.searchParams.get(key);
      if (!raw) continue;
      const target = new URL(raw, location.href);
      if (target.origin !== location.origin) return { key, target };
    }
  } catch {
    return null;
  }
  return null;
}

async function runSecurityAudit() {
  const startedAt = performance.now();
  const findings = [];
  const pageUrl = new URL(location.href);
  const safePage = `${pageUrl.origin}${pageUrl.pathname}`;

  const exposedKey = protectedKeys.find((name) => pageUrl.searchParams.has(name));
  if (exposedKey) {
    findings.push(auditFinding(
      "URL-TOKEN-001",
      "Sensitive value is present in the page URL",
      "high",
      "Data exposure",
      "Tokens in URLs can be copied into history, logs, analytics, screenshots, and referrer data.",
      `${safePage}?${exposedKey}=[redacted]`,
      "Remove the token from the query string. Send it in an Authorization header or keep the session in a Secure, HttpOnly cookie.",
      "Authorization: Bearer <token>",
      ["OWASP A02:2025", "CWE-598"],
    ));
  }

  const tokenizedLinks = [...document.querySelectorAll("a[href]")].flatMap((anchor) => {
    try {
      const url = new URL(anchor.href, location.href);
      const key = protectedKeys.find((name) => url.searchParams.has(name));
      return key ? [{ key, destination: `${url.origin}${url.pathname}` }] : [];
    } catch {
      return [];
    }
  });
  if (tokenizedLinks.length) {
    findings.push(auditFinding(
      "URL-TOKEN-001",
      "Sensitive value is embedded in a page link",
      "high",
      "Data exposure",
      "A user who follows or shares the link may copy the token into browser history, logs, analytics, screenshots, or referrer data.",
      `${tokenizedLinks.length} tokenized link(s) found; ${tokenizedLinks[0].key} was redacted`,
      "Remove credentials from links. Use a short-lived server-side route identifier, an Authorization header, or a Secure, HttpOnly session cookie.",
      "Authorization: Bearer <token>",
      ["OWASP A02:2025", "CWE-598"],
    ));
  }

  const riskyForms = [...document.forms].flatMap((form) => {
    const destination = new URL(form.action || location.href, location.href);
    const sensitive = form.querySelector(
      "[data-traceglass-sensitive],input[type='password'],input[name*='card' i],input[name*='token' i],input[autocomplete='cc-number']",
    );
    return destination.origin !== location.origin && sensitive
      ? [{ destination, category: fieldCategory(sensitive) }]
      : [];
  });
  if (riskyForms.length) {
    const destinations = [...new Set(riskyForms.map((item) => item.destination.origin))];
    findings.push(auditFinding(
      "FORM-ORIGIN-001",
      "Sensitive form submits to another origin",
      "high",
      "Form security",
      "A login or payment field can leave the website through a form destination controlled by another origin.",
      `${riskyForms.length} form(s) send a ${riskyForms[0].category} to ${destinations.join(", ")}`,
      "Submit sensitive forms only to a reviewed same-origin endpoint. If a trusted payment provider is required, document and allowlist its exact HTTPS origin.",
      '<form action="/api/submit" method="post">',
      ["OWASP A03:2025", "CWE-830"],
    ));
  }

  const redirectLinks = [...document.querySelectorAll("a[href]")]
    .map(externalRedirectTarget)
    .filter(Boolean);
  if (redirectLinks.length) {
    const destinations = [...new Set(redirectLinks.map((item) => item.target.origin))];
    findings.push(auditFinding(
      "REDIRECT-DEST-001",
      "Redirect link accepts an external destination",
      "medium",
      "Navigation",
      "An unchecked redirect parameter can be abused to send users from a trusted website to a phishing page.",
      `${redirectLinks.length} link(s) can redirect to ${destinations.join(", ")}`,
      "Use server-side route identifiers or allowlist exact destinations. Never redirect directly to an unvalidated URL parameter.",
      "const routes = { dashboard: '/dashboard' };",
      ["OWASP A01:2025", "CWE-601"],
    ));
  }

  const markedSinks = document.querySelectorAll("[data-traceglass-unsafe-html]").length;
  const inlineSinkScripts = [...document.querySelectorAll("script:not([src]):not([type='application/json'])")]
    .filter((script) => /\.innerHTML\s*=|insertAdjacentHTML\s*\(|document\.write\s*\(|\beval\s*\(/.test(script.textContent || ""))
    .length;
  if (markedSinks || inlineSinkScripts) {
    findings.push(auditFinding(
      "DOM-XSS-HEURISTIC-001",
      "Potential unsafe HTML injection sink found",
      "high",
      "Client-side injection",
      "Writing untrusted text as HTML can allow browser script execution. This is a heuristic finding and should be confirmed against the relevant source code.",
      `${markedSinks + inlineSinkScripts} potential DOM HTML sink(s) found; page content was not stored`,
      "Render untrusted values as text. If HTML is genuinely required, sanitize it with a maintained allowlist-based sanitizer before insertion.",
      "element.textContent = untrustedValue",
      ["OWASP A05:2025", "CWE-79"],
    ));
  }

  if (pageUrl.protocol === "https:") {
    const insecureResources = [...document.querySelectorAll("script[src],img[src],iframe[src],link[href]")]
      .map((element) => element.src || element.href)
      .filter((value) => value?.startsWith("http://"));
    if (insecureResources.length) {
      findings.push(auditFinding(
        "MIXED-CONTENT-001",
        "HTTPS page loads an insecure resource",
        "high",
        "Transport security",
        "HTTP resources weaken an HTTPS page and may be blocked or modified in transit.",
        `${insecureResources.length} insecure resource(s) found; URLs were not stored`,
        "Serve every script, image, stylesheet, and frame over HTTPS or from a same-origin relative path.",
        '<script src="/assets/app.js"></script>',
        ["OWASP A02:2025", "CWE-319"],
      ));
    }
  }

  try {
    const response = await fetch(pageUrl.href, {
      method: "HEAD",
      credentials: "same-origin",
      cache: "no-store",
    });
    const csp = response.headers.get("content-security-policy") ||
      document.querySelector("meta[http-equiv='Content-Security-Policy' i]")?.content || "";
    const frameOptions = response.headers.get("x-frame-options") || "";
    const referrerPolicy = response.headers.get("referrer-policy") ||
      document.querySelector("meta[name='referrer' i]")?.content || "";
    const contentTypeOptions = response.headers.get("x-content-type-options") || "";

    if (!csp) {
      findings.push(auditFinding(
        "CSP-HEADER-001",
        "Content Security Policy is missing",
        "medium",
        "Browser hardening",
        "Without a CSP, the browser has fewer restrictions on where scripts and other resources may load from.",
        "No Content-Security-Policy response header or meta policy was found",
        "Start with a restrictive policy, then add only the sources your application genuinely needs.",
        "Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'",
        ["OWASP A05:2025", "CWE-693"],
      ));
    }

    if (!frameOptions && !/frame-ancestors/i.test(csp)) {
      findings.push(auditFinding(
        "FRAME-POLICY-001",
        "Page can be embedded without a frame policy",
        "medium",
        "Clickjacking protection",
        "A malicious site may be able to place this page in a deceptive frame.",
        "Neither CSP frame-ancestors nor X-Frame-Options was found",
        "Prefer CSP frame-ancestors. Use 'none' when framing is never required, or allowlist the exact parent origins.",
        "Content-Security-Policy: frame-ancestors 'none'",
        ["OWASP A02:2025", "CWE-1021"],
      ));
    }

    if (!referrerPolicy) {
      findings.push(auditFinding(
        "REFERRER-POLICY-001",
        "Referrer policy is not declared",
        "low",
        "Privacy",
        "A clear referrer policy reduces accidental URL information sharing during navigation.",
        "No Referrer-Policy response header or meta policy was found",
        "Set a policy that fits the application. strict-origin-when-cross-origin is a practical default.",
        "Referrer-Policy: strict-origin-when-cross-origin",
        ["OWASP A02:2025", "CWE-200"],
      ));
    }

    if (contentTypeOptions.toLowerCase() !== "nosniff") {
      findings.push(auditFinding(
        "NOSNIFF-HEADER-001",
        "MIME sniffing protection is missing",
        "low",
        "Browser hardening",
        "Browsers should be told not to reinterpret a response as a different content type.",
        "X-Content-Type-Options: nosniff was not found",
        "Add the nosniff response header to application responses.",
        "X-Content-Type-Options: nosniff",
        ["OWASP A05:2025", "CWE-693"],
      ));
    }
  } catch {
    findings.push(auditFinding(
      "HEADER-CHECK-001",
      "Response headers could not be inspected",
      "low",
      "Audit coverage",
      "The page structure was checked, but the development server did not return an inspectable HEAD response.",
      "Header inspection unavailable for this run",
      "Allow HEAD requests on the development server, then run the audit again.",
      "HEAD / 200 OK",
      ["OWASP A05:2025"],
    ));
  }

  const high = findings.filter((finding) => finding.severity === "high").length;
  const medium = findings.filter((finding) => finding.severity === "medium").length;
  const low = findings.filter((finding) => finding.severity === "low").length;
  const score = Math.max(0, 100 - (high * 22) - (medium * 10) - (low * 3));
  const audit = {
    id: crypto.randomUUID(),
    schema: "traceglass.audit.v1",
    title: document.title.slice(0, 120) || "Untitled local site",
    url: safePage,
    origin: pageUrl.origin,
    createdAt: Date.now(),
    durationMs: Math.max(1, Math.round(performance.now() - startedAt)),
    checks: 9,
    score,
    status: high ? "Action required" : medium ? "Review" : findings.length ? "Minor fixes" : "No findings",
    findings,
    privacy: "No form values, tokens, page content, or full query strings were stored.",
  };

  return new Promise((resolve) => {
    chrome.runtime.sendMessage({ type: "SAVE_AUDIT", audit }, (response) => {
      publish("TRACEGLASS_AUDIT", { audit: response?.audit ?? audit });
      if (response?.auditHistory) {
        publish("TRACEGLASS_AUDIT_HISTORY", { auditHistory: response.auditHistory });
      }
      resolve(response?.audit ?? audit);
    });
  });
}

function inspectTokenUrl(rawUrl, domEvent) {
  const url = new URL(rawUrl, location.href);
  const key = protectedKeys.find((name) => url.searchParams.has(name));
  if (!key) return false;
  domEvent?.preventDefault();
  const value = url.searchParams.get(key) || "";
  const ctx = context(
    "Token exposure",
    "URL-TOKEN-001",
    "A protected parameter appeared in a navigation URL.",
    ["OWASP A02:2025", "CWE-598"],
  );
  startCase([
    makeEvent("navigation", "Navigation requested", `${url.origin}${url.pathname}`, "info", ctx),
    makeEvent("detection", "Sensitive token found", `${key}=****${value.slice(-4)}`, "high", ctx),
    makeEvent("detection", "Rule matched", ctx.rule, "high", ctx),
    makeEvent("mitigation", "Navigation contained", "The token did not leave the test page", "high", {
      ...ctx,
      reason: "The extension prevented the navigation before transmission.",
    }),
  ]);
  showNotice(ctx.scenario, ctx.rule);
  return true;
}

function inspectRedirect(rawUrl, domEvent) {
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
    makeEvent("mitigation", "Redirect contained", "Navigation stayed on the lab page", "high", ctx),
  ]);
  showNotice(ctx.scenario, ctx.rule);
  return true;
}

function inspectForm(form, domEvent) {
  const destination = new URL(form.action || location.href, location.href);
  const sensitive = form.querySelector(
    "[data-traceglass-sensitive],input[type='password'],input[name*='card' i],input[name*='token' i]",
  );
  if (destination.origin === location.origin || !sensitive) return false;
  domEvent.preventDefault();
  const ctx = context(
    "Formjacking",
    "FORM-ORIGIN-001",
    "A form containing a protected field targeted a different origin.",
    ["OWASP A03:2025", "CWE-830"],
  );
  startCase([
    makeEvent("navigation", "Form submission requested", destination.origin + destination.pathname, "info", ctx),
    makeEvent("detection", "Protected form field found", sensitive.name || sensitive.type, "high", ctx),
    makeEvent("detection", "Rule matched", ctx.rule, "high", ctx),
    makeEvent("mitigation", "Submission contained", "No form values were transmitted", "high", ctx),
  ]);
  showNotice(ctx.scenario, ctx.rule);
  return true;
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
      makeEvent("detection", "Protected value in script request", `${data.key}=****${data.last4}`, "high", ctx),
      makeEvent("detection", "Rule matched", ctx.rule, "high", ctx),
      makeEvent("mitigation", "Script request contained", "The patched browser API returned a synthetic response", "high", ctx),
    ]);
    showNotice(ctx.scenario, ctx.rule);
    return;
  }

  if (data.type === "CORS_PERMISSIVE") {
    const ctx = context(
      "CORS policy review",
      "CORS-ORIGIN-001",
      "A cross-origin response allowed every origin and needs an intent review.",
      ["OWASP A02:2025", "CWE-942"],
      "Review",
    );
    startCase([
      makeEvent("navigation", "Cross-origin response observed", data.destination, "info", ctx),
      makeEvent("detection", "Wildcard origin found", "access-control-allow-origin: *", "info", ctx),
      makeEvent("detection", "Rule matched", ctx.rule, "high", ctx),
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
    root.innerHTML = '<style>*{box-sizing:border-box}.cover{width:100%;height:100vh;display:grid;place-items:center;background:#17191d;color:#f4f1ea;font:14px Segoe UI,sans-serif}.message{text-align:center}.message b{letter-spacing:.12em}.message p{color:#9fa1a5}</style><div class="cover"><div class="message"><b>TRACEGLASS</b><p>Unexpected frame contained</p></div></div>';
    (document.body ?? document.documentElement).appendChild(host);
    showNotice(ctx.scenario, ctx.rule);
  };

  if (document.readyState === "complete") {
    setTimeout(cover, 0);
  } else {
    window.addEventListener("load", () => setTimeout(cover, 0), { once: true });
  }
}

document.addEventListener(
  "click",
  (event) => {
    const anchor = event.target.closest?.("a[href]");
    if (anchor && !inspectRedirect(anchor.href, event)) inspectTokenUrl(anchor.href, event);
  },
  true,
);

document.addEventListener(
  "submit",
  (event) => {
    if (event.target instanceof HTMLFormElement) inspectForm(event.target, event);
  },
  true,
);

window.addEventListener("message", (event) => {
  if (event.source !== window) return;
  if (event.data?.source === "traceglass-page-monitor") {
    inspectPageSignal(event.data);
    return;
  }
  if (event.data?.source !== "traceglass-dashboard") return;
  if (event.data.type === "TRACEGLASS_PING") {
    publish("TRACEGLASS_READY");
    return;
  }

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
    if (Object.hasOwn(response ?? {}, "audit")) {
      publish("TRACEGLASS_AUDIT", { audit: response.audit });
    }
    if (response?.auditHistory) {
      publish("TRACEGLASS_AUDIT_HISTORY", { auditHistory: response.auditHistory });
    }
  });
});

chrome.runtime.onMessage.addListener((message, _sender, respond) => {
  if (message.type !== "RUN_SECURITY_AUDIT") return false;
  if (window.top !== window.self) return false;
  runSecurityAudit()
    .then((audit) => respond({ audit }))
    .catch(() => respond({ error: "The page could not be audited. Refresh it and try again." }));
  return true;
});

publish("TRACEGLASS_READY");
if (window.top !== window.self) inspectFrame();
else if (location.search && !inspectRedirect(location.href)) inspectTokenUrl(location.href);
