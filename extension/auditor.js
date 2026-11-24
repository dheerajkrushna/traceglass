(() => {
  if (globalThis.__traceglassAuditorInstalled) return;
  Object.defineProperty(globalThis, "__traceglassAuditorInstalled", { value: true });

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
  const severityWeight = { high: 22, medium: 10, low: 3, info: 0 };
  const severityRank = { high: 0, medium: 1, low: 2, info: 3 };

  const findProtectedKey = (params) =>
    [...params.keys()].find((key) => protectedKeys.has(key.toLowerCase()));

  const safeUrl = (raw, base = location.href) => {
    try {
      return new URL(raw, base);
    } catch {
      return null;
    }
  };

  const safeDestination = (url) => `${url.origin}${url.pathname}`;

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

  function finding({
    rule,
    title,
    severity,
    confidence = "confirmed",
    category,
    summary,
    attack,
    impact,
    evidence,
    fix,
    code,
    verification,
    mapping,
  }) {
    return {
      id: crypto.randomUUID(),
      rule,
      title,
      severity,
      confidence,
      category,
      summary,
      attack,
      impact,
      evidence,
      fix,
      code,
      verification,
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
    const url = safeUrl(anchor.href);
    if (!url) return null;
    for (const key of ["redirect", "redirect_uri", "return", "returnTo", "next", "url", "continue"]) {
      const raw = url.searchParams.get(key);
      if (!raw) continue;
      const target = safeUrl(raw);
      if (target && target.origin !== location.origin) return { key, target };
    }
    return null;
  }

  function gradeFor(score) {
    if (score >= 90) return "A";
    if (score >= 80) return "B";
    if (score >= 70) return "C";
    if (score >= 55) return "D";
    return "F";
  }

  async function runSecurityAudit() {
    const startedAt = performance.now();
    const findings = [];
    const pageUrl = new URL(location.href);
    const sanitizedPathname = sanitizePathname(pageUrl.pathname);
    const pagePath = `${pageUrl.origin}${sanitizedPathname}`;
    const headerRequestUrl = `${pageUrl.origin}${pageUrl.pathname}`;
    const sensitiveSelector = "[data-traceglass-sensitive],input[type='password'],input[name*='card' i],input[name*='token' i],input[name*='secret' i],input[autocomplete='cc-number']";

    const exposedKey = findProtectedKey(pageUrl.searchParams);
    if (exposedKey) {
      findings.push(finding({
        rule: "URL-TOKEN-001",
        title: "Sensitive value is present in the page URL",
        severity: "high",
        category: "Data exposure",
        summary: "A credential-like parameter is visible in the current address.",
        attack: "An attacker could recover the value from browser history, copied links, analytics, proxy logs, screenshots, or a Referer header.",
        impact: "A leaked session or API credential may let another person act as the affected user until the credential expires or is revoked.",
        evidence: `${pagePath}?${exposedKey}=[redacted]`,
        fix: "Remove credentials from query strings. Keep sessions in Secure, HttpOnly cookies or send API credentials in an Authorization header.",
        code: "Authorization: Bearer <token>",
        verification: "Reload with a clean URL and audit again. URL-TOKEN-001 should no longer appear.",
        mapping: ["OWASP A04:2025", "CWE-598"],
      }));
    }

    if (sanitizedPathname !== pageUrl.pathname) {
      findings.push(finding({
        rule: "URL-PATH-CREDENTIAL-001",
        title: "Credential-like value may be present in the URL path",
        severity: "high",
        confidence: "review",
        category: "Data exposure",
        summary: "A route segment looks like an opaque token placed directly in the address.",
        attack: "URL paths can be copied into browser history, reverse-proxy logs, analytics, screenshots, support messages, and referral data.",
        impact: "If the segment is a password-reset, invitation, session, or API credential, anyone who obtains it may be able to reuse the privileged link.",
        evidence: `${pagePath} (credential-like segment redacted)`,
        fix: "Exchange one-time links immediately, keep them short-lived, avoid loading third-party resources on token pages, and replace the visible URL after successful exchange.",
        code: "history.replaceState(null, '', '/account')",
        verification: "Confirm the sensitive route is single-use and expires quickly, then verify that the browser address no longer contains the credential after exchange.",
        mapping: ["OWASP A04:2025", "CWE-598"],
      }));
    }

    const tokenizedLinks = [...document.querySelectorAll("a[href]")].flatMap((anchor) => {
      const url = safeUrl(anchor.href);
      if (!url) return [];
      const key = findProtectedKey(url.searchParams);
      return key ? [{ key, destination: safeDestination(url) }] : [];
    });
    if (tokenizedLinks.length) {
      findings.push(finding({
        rule: "URL-TOKEN-001",
        title: "Sensitive value is embedded in a page link",
        severity: "high",
        category: "Data exposure",
        summary: "One or more links place a credential-like value in the destination URL.",
        attack: "An attacker could obtain the credential when the link is shared, logged, copied, screenshotted, or sent to another origin as referral data.",
        impact: "The exposed value may provide unauthorized access to an account, API, or private resource.",
        evidence: `${tokenizedLinks.length} tokenized link(s) found; ${tokenizedLinks[0].key} was fully redacted`,
        fix: "Replace credential-bearing links with a short-lived server-side route identifier, a secure session cookie, or an Authorization header.",
        code: "Authorization: Bearer <token>",
        verification: "Inspect generated links and audit again. No access, refresh, session, API, or JWT value should appear in a URL.",
        mapping: ["OWASP A04:2025", "CWE-598"],
      }));
    }

    let storageKeyCount = 0;
    try {
      storageKeyCount = [localStorage, sessionStorage].reduce((total, storage) => {
        let matches = 0;
        for (let index = 0; index < storage.length; index += 1) {
          const key = storage.key(index) || "";
          if (/token|jwt|auth|session|secret/i.test(key)) matches += 1;
        }
        return total + matches;
      }, 0);
    } catch {
      storageKeyCount = 0;
    }
    if (storageKeyCount) {
      findings.push(finding({
        rule: "WEB-STORAGE-AUTH-001",
        title: "Authentication-like data may be kept in web storage",
        severity: "medium",
        confidence: "review",
        category: "Session storage",
        summary: "A localStorage or sessionStorage key name suggests that authentication data may be accessible to page JavaScript.",
        attack: "If any script injection occurs, malicious JavaScript could read browser storage and send a stored credential elsewhere.",
        impact: "A stolen token may let an attacker reuse the victim’s session or API access.",
        evidence: `${storageKeyCount} authentication-like storage key name(s) found; names and values were not stored`,
        fix: "Prefer Secure, HttpOnly, SameSite cookies for browser sessions. If web storage is unavoidable, use short-lived tokens and a strict CSP while minimizing third-party script access.",
        code: "Set-Cookie: session=<value>; Secure; HttpOnly; SameSite=Lax",
        verification: "Confirm no long-lived session credential remains readable from localStorage or sessionStorage, then audit again.",
        mapping: ["OWASP A07:2025", "CWE-922"],
      }));
    }

    let visibleAuthCookies = 0;
    try {
      visibleAuthCookies = document.cookie
        .split(";")
        .map((part) => part.split("=", 1)[0].trim())
        .filter((name) => name && /token|jwt|auth|session|secret/i.test(name)).length;
    } catch {
      visibleAuthCookies = 0;
    }
    if (visibleAuthCookies) {
      findings.push(finding({
        rule: "COOKIE-HTTPONLY-001",
        title: "Authentication-like cookie is readable by JavaScript",
        severity: "medium",
        confidence: "review",
        category: "Session security",
        summary: "A cookie name suggests session or authentication data is accessible to page scripts.",
        attack: "If an attacker gains script execution in the page, JavaScript-readable session cookies can be copied and sent elsewhere.",
        impact: "The attacker may be able to reuse the victim’s authenticated session.",
        evidence: `${visibleAuthCookies} authentication-like cookie name(s) are script-readable; names and values were not stored`,
        fix: "Set server-managed session cookies with HttpOnly, Secure, and an appropriate SameSite value.",
        code: "Set-Cookie: session=<value>; Secure; HttpOnly; SameSite=Lax",
        verification: "Confirm the session cookie no longer appears through document.cookie and remains present in the browser cookie inspector.",
        mapping: ["OWASP A07:2025", "CWE-1004"],
      }));
    }

    const forms = [...document.forms].map((form) => ({
      form,
      destination: safeUrl(form.action || location.href),
      sensitive: form.querySelector(sensitiveSelector),
    })).filter((item) => item.destination);

    const riskyForms = forms.filter(({ destination, sensitive }) =>
      destination.origin !== location.origin && sensitive,
    );
    if (riskyForms.length) {
      const destinations = [...new Set(riskyForms.map((item) => item.destination.origin))];
      findings.push(finding({
        rule: "FORM-ORIGIN-001",
        title: "Sensitive form submits to another origin",
        severity: "high",
        category: "Form security",
        summary: "A form can send a protected field to a different website.",
        attack: "An attacker who changes the form destination—or injects a look-alike form—could receive passwords, payment details, or authentication data when a user clicks submit.",
        impact: "Users may lose account credentials, payment information, or other private data without an obvious warning.",
        evidence: `${riskyForms.length} form(s) send a ${fieldCategory(riskyForms[0].sensitive)} to ${destinations.join(", ")}`,
        fix: "Post sensitive forms to a reviewed same-origin endpoint. If a payment provider is required, allowlist its exact HTTPS origin and document why it is trusted.",
        code: '<form action="/api/submit" method="post">',
        verification: "Confirm the final form action is expected and HTTPS, then audit again. FORM-ORIGIN-001 should disappear.",
        mapping: ["OWASP A08:2025", "CWE-830"],
      }));
    }

    const getSensitiveForms = forms.filter(({ form, sensitive }) =>
      sensitive && (form.method || "get").toLowerCase() === "get",
    );
    if (getSensitiveForms.length) {
      findings.push(finding({
        rule: "FORM-METHOD-001",
        title: "Sensitive form uses the GET method",
        severity: "high",
        category: "Form security",
        summary: "A protected field may be appended to the URL when the form is submitted.",
        attack: "An attacker with access to browser history, server logs, analytics, referral data, or a shared screen could recover the submitted value.",
        impact: "Passwords, tokens, or payment values can remain exposed long after the form submission.",
        evidence: `${getSensitiveForms.length} sensitive form(s) use GET; field values were not read`,
        fix: "Use POST for sensitive submissions and protect the endpoint with HTTPS, server-side validation, and appropriate CSRF defenses.",
        code: '<form action="/login" method="post">',
        verification: "Submit only synthetic data, confirm the address bar stays clean, and audit again.",
        mapping: ["OWASP A04:2025", "CWE-598"],
      }));
    }

    const downgradeForms = forms.filter(({ destination }) =>
      pageUrl.protocol === "https:" && destination.protocol === "http:",
    );
    if (downgradeForms.length) {
      findings.push(finding({
        rule: "FORM-TRANSPORT-001",
        title: "Form downgrades data to insecure HTTP",
        severity: "high",
        category: "Transport security",
        summary: "A form on an HTTPS page submits over an unencrypted connection.",
        attack: "Someone on the network path could read or alter the submitted data before it reaches the server.",
        impact: "Credentials and personal information may be intercepted or redirected.",
        evidence: `${downgradeForms.length} form action(s) use HTTP; destination paths were not stored`,
        fix: "Submit every production form to an HTTPS endpoint and redirect HTTP requests before accepting data.",
        code: '<form action="https://example.com/api/submit" method="post">',
        verification: "Confirm every form action resolves to HTTPS and rerun the audit.",
        mapping: ["OWASP A04:2025", "CWE-319"],
      }));
    }

    const redirectLinks = [...document.querySelectorAll("a[href]")]
      .map(externalRedirectTarget)
      .filter(Boolean);
    if (redirectLinks.length) {
      const destinations = [...new Set(redirectLinks.map((item) => item.target.origin))];
      findings.push(finding({
        rule: "REDIRECT-DEST-001",
        title: "Redirect link accepts an external destination",
        severity: "medium",
        confidence: "review",
        category: "Navigation",
        summary: "A link carries an external destination inside a redirect-style parameter.",
        attack: "An attacker could replace the destination with a phishing page while keeping your trusted domain at the start of the link.",
        impact: "Users may disclose credentials or install unwanted software because they trust the original domain.",
        evidence: `${redirectLinks.length} redirect link(s) can target ${destinations.join(", ")}`,
        fix: "Use server-side route identifiers or allowlist exact destinations. Do not redirect directly to an arbitrary URL parameter.",
        code: "const routes = { dashboard: '/dashboard' };",
        verification: "Try an unapproved external destination. The application should reject it or use a known local route.",
        mapping: ["OWASP A01:2025", "CWE-601"],
      }));
    }

    const markedSinks = document.querySelectorAll("[data-traceglass-unsafe-html]").length;
    const inlineSinkScripts = [...document.querySelectorAll("script:not([src]):not([type='application/json'])")]
      .filter((script) => /\.innerHTML\s*=|insertAdjacentHTML\s*\(|document\.write\s*\(|\beval\s*\(/.test(script.textContent || ""))
      .length;
    if (markedSinks || inlineSinkScripts) {
      findings.push(finding({
        rule: "DOM-XSS-HEURISTIC-001",
        title: "Potential unsafe HTML injection sink found",
        severity: "medium",
        confidence: "review",
        category: "Client-side injection",
        summary: "The page contains a pattern that may interpret untrusted text as HTML or JavaScript.",
        attack: "If user-controlled text reaches this sink without robust sanitization, an attacker could run script in another user’s browser under your site’s origin.",
        impact: "Injected script may read accessible data, change the page, perform actions as the user, or send data elsewhere.",
        evidence: `${markedSinks + inlineSinkScripts} potential DOM execution sink(s) found; source values and page content were not stored`,
        fix: "Render untrusted values as text. If HTML is required, sanitize it with a maintained allowlist-based sanitizer and enforce a restrictive CSP.",
        code: "element.textContent = untrustedValue",
        verification: "Trace the value entering the sink, test with a harmless synthetic payload, then rerun the audit after replacing or sanitizing the sink.",
        mapping: ["OWASP A05:2025", "CWE-79"],
      }));
    }

    const insecureResources = pageUrl.protocol === "https:"
      ? [...document.querySelectorAll("script[src],img[src],iframe[src],link[href],audio[src],video[src]")]
        .map((element) => element.src || element.href)
        .filter((value) => value?.startsWith("http://"))
      : [];
    if (insecureResources.length) {
      findings.push(finding({
        rule: "MIXED-CONTENT-001",
        title: "HTTPS page loads an insecure resource",
        severity: "high",
        category: "Transport security",
        summary: "At least one page resource uses unencrypted HTTP.",
        attack: "Someone on the network path could replace an insecure script, frame, image, or stylesheet while the page loads.",
        impact: "Modified active content can compromise the page; passive content can leak information or damage user trust.",
        evidence: `${insecureResources.length} insecure resource(s) found; resource URLs were not stored`,
        fix: "Serve every resource over HTTPS or use a reviewed same-origin relative path.",
        code: '<script src="/assets/app.js"></script>',
        verification: "Use the browser network panel to confirm there are no HTTP requests, then rerun the audit.",
        mapping: ["OWASP A04:2025", "CWE-319"],
      }));
    }

    const externalScriptsWithoutIntegrity = [...document.querySelectorAll("script[src]")].filter((script) => {
      const url = safeUrl(script.src);
      return url && url.origin !== location.origin && !script.integrity;
    });
    if (externalScriptsWithoutIntegrity.length) {
      findings.push(finding({
        rule: "SRI-SCRIPT-001",
        title: "Third-party script has no integrity pin",
        severity: "medium",
        confidence: "review",
        category: "Supply-chain security",
        summary: "A script is executed directly from another origin without a Subresource Integrity hash.",
        attack: "If the third-party host, account, or delivery path is compromised, altered JavaScript could execute for every visitor.",
        impact: "A compromised dependency can steal accessible data, alter transactions, or take over the application experience.",
        evidence: `${externalScriptsWithoutIntegrity.length} cross-origin script(s) lack an integrity attribute; URLs were not stored`,
        fix: "Self-host reviewed scripts or pin versioned static assets with integrity and crossorigin attributes. Confirm the provider supports immutable files before using SRI.",
        code: '<script src="https://cdn.example/app.js" integrity="sha384-..." crossorigin="anonymous"></script>',
        verification: "Confirm every required third-party script is version-pinned and integrity-protected, or document why an updating vendor script is trusted.",
        mapping: ["OWASP A03:2025", "CWE-353"],
      }));
    }

    const unsandboxedFrames = [...document.querySelectorAll("iframe[src]")].filter((frame) => {
      const url = safeUrl(frame.src);
      return url && url.origin !== location.origin && !frame.hasAttribute("sandbox");
    });
    if (unsandboxedFrames.length) {
      findings.push(finding({
        rule: "IFRAME-SANDBOX-001",
        title: "Third-party frame is not sandboxed",
        severity: "medium",
        confidence: "review",
        category: "Embedded content",
        summary: "Cross-origin content is embedded without an iframe sandbox policy.",
        attack: "A compromised or malicious embedded page may open popups, navigate users, submit forms, or request powerful capabilities allowed by the browser.",
        impact: "Visitors can be redirected or manipulated through content that appears to be part of your site.",
        evidence: `${unsandboxedFrames.length} cross-origin iframe(s) have no sandbox attribute; source URLs were not stored`,
        fix: "Add an empty sandbox first, then allow only the minimum capabilities the integration genuinely needs.",
        code: '<iframe src="https://example.com/embed" sandbox="allow-scripts"></iframe>',
        verification: "Test the integration with the narrowest sandbox tokens and rerun the audit.",
        mapping: ["OWASP A02:2025", "CWE-829"],
      }));
    }

    let headersInspected = false;
    try {
      const response = await fetch(headerRequestUrl, {
        method: "HEAD",
        credentials: "same-origin",
        cache: "no-store",
      });
      if (!response.ok || new URL(response.url).origin !== pageUrl.origin) {
        throw new Error("header response unavailable");
      }
      headersInspected = true;
      const headerCsp = response.headers.get("content-security-policy") || "";
      const metaCsp = document.querySelector("meta[http-equiv='Content-Security-Policy' i]")?.content || "";
      const csp = headerCsp || metaCsp;
      const frameOptions = response.headers.get("x-frame-options") || "";
      const referrerPolicy = response.headers.get("referrer-policy") ||
        document.querySelector("meta[name='referrer' i]")?.content || "";
      const contentTypeOptions = response.headers.get("x-content-type-options") || "";
      const permissionsPolicy = response.headers.get("permissions-policy") || "";
      const hsts = response.headers.get("strict-transport-security") || "";

      if (!csp) {
        findings.push(finding({
          rule: "CSP-HEADER-001",
          title: "Content Security Policy is missing",
          severity: "medium",
          category: "Browser hardening",
          summary: "The page does not declare where scripts and other resources are allowed to load from.",
          attack: "After finding an injection point, an attacker has fewer browser restrictions preventing injected code or remote resources from running.",
          impact: "A separate injection mistake can become easier to exploit and harder to contain.",
          evidence: "No Content-Security-Policy response header or meta policy was found",
          fix: "Start with a restrictive report-only policy, observe required sources, then enforce an allowlist with object-src and base-uri restrictions.",
          code: "Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
          verification: "Confirm the header is present on every HTML response and that the browser console shows no unexpected CSP violations.",
          mapping: ["OWASP A02:2025", "CWE-693"],
        }));
      } else if (/\bunsafe-eval\b/i.test(csp) || /(?:default-src|script-src)[^;]*\s\*\s*(?:;|$)/i.test(csp)) {
        findings.push(finding({
          rule: "CSP-WEAK-001",
          title: "Content Security Policy allows a dangerous script source",
          severity: "medium",
          category: "Browser hardening",
          summary: "The declared CSP contains unsafe-eval or a wildcard script source.",
          attack: "An attacker who reaches a script injection path may be able to execute code from a broad range of sources or through string evaluation.",
          impact: "The policy may provide much less containment than developers expect.",
          evidence: "A risky CSP script directive was found; the full policy was not stored",
          fix: "Remove unsafe-eval and wildcard script sources. Allowlist exact origins and migrate inline code to nonces or hashes where practical.",
          code: "Content-Security-Policy: script-src 'self'; object-src 'none'; base-uri 'self'",
          verification: "Use CSP report-only mode to remove broad sources, then audit the enforced policy again.",
          mapping: ["OWASP A02:2025", "CWE-693"],
        }));
      }

      const frameAncestors = headerCsp.match(/(?:^|;)\s*frame-ancestors\s+([^;]+)/i)?.[1]?.trim() || "";
      const validFrameOptions = /^(deny|sameorigin)$/i.test(frameOptions.trim());
      const restrictiveFrameAncestors = Boolean(frameAncestors) && !/(^|\s)\*(\s|$)/.test(frameAncestors);
      if (!validFrameOptions && !restrictiveFrameAncestors) {
        findings.push(finding({
          rule: "FRAME-POLICY-001",
          title: "Page can be embedded without a frame policy",
          severity: "medium",
          category: "Clickjacking protection",
          summary: "The response does not restrict which sites may place this page inside a frame.",
          attack: "An attacker could hide or overlay the framed page and trick a user into clicking a real button they cannot clearly see.",
          impact: "A user may unknowingly approve an action, change a setting, or submit data.",
          evidence: "Neither CSP frame-ancestors nor X-Frame-Options was found",
          fix: "Prefer CSP frame-ancestors. Use 'none' when framing is never required, or allowlist exact trusted parent origins.",
          code: "Content-Security-Policy: frame-ancestors 'none'",
          verification: "Try loading the page in an iframe from another origin. The browser should refuse it.",
          mapping: ["OWASP A02:2025", "CWE-1021"],
        }));
      }

      if (!referrerPolicy || /^(unsafe-url|no-referrer-when-downgrade)$/i.test(referrerPolicy.trim())) {
        findings.push(finding({
          rule: "REFERRER-POLICY-001",
          title: referrerPolicy ? "Referrer policy may disclose full URLs" : "Referrer policy is not declared",
          severity: "low",
          category: "Privacy",
          summary: "The application relies on the browser default for referral information.",
          attack: "A destination site may receive more source URL information than the developer intended, especially in older or embedded clients.",
          impact: "Internal paths or identifiers can be disclosed to another origin.",
          evidence: referrerPolicy ? "A permissive Referrer-Policy value was found" : "No Referrer-Policy response header or meta policy was found",
          fix: "Set a deliberate policy. strict-origin-when-cross-origin is a practical default; no-referrer is stricter.",
          code: "Referrer-Policy: strict-origin-when-cross-origin",
          verification: "Inspect an outgoing request and confirm its Referer header matches the chosen policy.",
          mapping: ["OWASP A02:2025", "CWE-200"],
        }));
      }

      if (contentTypeOptions.toLowerCase() !== "nosniff") {
        findings.push(finding({
          rule: "NOSNIFF-HEADER-001",
          title: "MIME sniffing protection is missing",
          severity: "low",
          category: "Browser hardening",
          summary: "The browser is not explicitly told to respect declared response content types.",
          attack: "Under certain upload or content-type mistakes, a browser may interpret a response as executable content instead of plain data.",
          impact: "A separate file-handling mistake can become a script-execution issue.",
          evidence: "X-Content-Type-Options: nosniff was not found",
          fix: "Return nosniff on application responses and send accurate Content-Type values.",
          code: "X-Content-Type-Options: nosniff",
          verification: "Inspect the document response headers and confirm nosniff is present.",
          mapping: ["OWASP A02:2025", "CWE-693"],
        }));
      }

      if (!permissionsPolicy) {
        findings.push(finding({
          rule: "PERMISSIONS-POLICY-001",
          title: "Browser capability policy is not declared",
          severity: "low",
          category: "Browser hardening",
          summary: "The page does not explicitly restrict capabilities such as camera, microphone, or geolocation.",
          attack: "A compromised third-party frame or future feature may request browser capabilities that the application never intended to expose.",
          impact: "Users may see unnecessary permission prompts or grant sensitive capabilities to embedded content.",
          evidence: "No Permissions-Policy response header was found",
          fix: "Disable capabilities the site does not use and selectively allow the few that are required.",
          code: "Permissions-Policy: camera=(), microphone=(), geolocation=()",
          verification: "Confirm the response header is present and required features still work.",
          mapping: ["OWASP A02:2025", "CWE-693"],
        }));
      }

      if (pageUrl.protocol === "https:" && !hsts) {
        findings.push(finding({
          rule: "HSTS-HEADER-001",
          title: "HTTPS downgrade protection is missing",
          severity: "medium",
          category: "Transport security",
          summary: "The HTTPS response does not tell supported browsers to require HTTPS for future visits.",
          attack: "On a hostile network, an attacker may try to keep a first-time visitor on HTTP before the site redirects to HTTPS.",
          impact: "Traffic may be observed or modified during a downgrade window.",
          evidence: "No Strict-Transport-Security response header was found",
          fix: "After confirming the entire domain works on HTTPS, enable HSTS with a cautious max-age and expand it deliberately.",
          code: "Strict-Transport-Security: max-age=31536000; includeSubDomains",
          verification: "Inspect an HTTPS response and confirm HSTS is present. Do not enable includeSubDomains until every subdomain supports HTTPS.",
          mapping: ["OWASP A04:2025", "CWE-319"],
        }));
      }
    } catch {
      findings.push(finding({
        rule: "HEADER-CHECK-001",
        title: "Response headers could not be inspected",
        severity: "info",
        confidence: "review",
        category: "Audit coverage",
        summary: "DOM checks completed, but this run could not verify browser security headers.",
        attack: "This is not a confirmed vulnerability. It means the audit could not rule out missing header protections.",
        impact: "The reported score is provisional because part of the passive review was unavailable.",
        evidence: "The page did not return an inspectable same-origin HEAD response",
        fix: "Allow HEAD requests on the reviewed page or inspect the document response headers manually in developer tools.",
        code: "HEAD / 200 OK",
        verification: "Run the audit again after HEAD is supported and confirm the coverage status changes to Complete.",
        mapping: ["OWASP A02:2025"],
      }));
    }

    findings.sort((a, b) => severityRank[a.severity] - severityRank[b.severity]);
    const summary = findings.reduce((counts, item) => {
      counts[item.severity] += 1;
      return counts;
    }, { high: 0, medium: 0, low: 0, info: 0 });
    const scoredRules = new Map();
    for (const item of findings) {
      const previous = scoredRules.get(item.rule);
      if (!previous || severityRank[item.severity] < severityRank[previous]) {
        scoredRules.set(item.rule, item.severity);
      }
    }
    const rawScore = Math.max(0, 100 - [...scoredRules.values()].reduce(
      (total, severity) => total + severityWeight[severity],
      0,
    ));
    const score = headersInspected ? rawScore : null;
    const audit = {
      id: crypto.randomUUID(),
      schema: "traceglass.audit.v2",
      version: "1.3.0",
      title: document.title.slice(0, 120) || "Untitled website",
      url: pagePath,
      origin: pageUrl.origin,
      createdAt: Date.now(),
      durationMs: Math.max(1, Math.round(performance.now() - startedAt)),
      mode: ["localhost", "127.0.0.1"].includes(pageUrl.hostname)
        ? "Local development"
        : "Authorized active-tab review",
      checks: 18,
      score,
      grade: score === null ? null : gradeFor(score),
      status: summary.high ? "Action required" : summary.medium ? "Review" : !headersInspected ? "Partial review" : summary.low ? "Minor fixes" : "No findings",
      summary,
      coverage: {
        status: headersInspected ? "Complete" : "Partial",
        percent: headersInspected ? 100 : 59,
        headersInspected,
        passive: true,
      },
      findings,
      privacy: "Stored only on this device: page title, origin/path, and sanitized findings. Form values, credentials, page body, and query strings are never stored.",
      limitations: [
        "Passive browser-side review only; no exploit payloads or destructive requests were sent.",
        "Server code, database authorization, dependency vulnerabilities, and business logic require separate testing.",
        "A clean result reduces obvious browser-side risk but is not a security guarantee.",
      ],
    };

    return new Promise((resolve) => {
      chrome.runtime.sendMessage({ type: "SAVE_AUDIT", audit }, (response) =>
        resolve(response?.audit ?? audit),
      );
    });
  }

  chrome.runtime.onMessage.addListener((message, _sender, respond) => {
    if (message.type !== "RUN_SECURITY_AUDIT" || window.top !== window.self) return false;
    runSecurityAudit()
      .then((audit) => respond({ audit }))
      .catch(() => respond({ error: "The page could not be audited. Refresh it and try again." }));
    return true;
  });
})();
