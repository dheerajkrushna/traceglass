# Traceglass

Traceglass is a privacy-first browser security preflight for students and developers building websites with AI-assisted tools. It performs passive, non-destructive checks on the page the user explicitly chooses, explains how each weakness could be abused, shows the likely impact, recommends a practical fix, and provides a safe retest condition.

The Chrome extension is the product. The web application provides the official dashboard and controlled localhost practice environments. Extension v1.3.0 also includes a secure extension-native report that works without giving the reviewed website access to saved results.

## What Traceglass checks

After the user selects **Audit this page**, Traceglass reviews the active HTTP or HTTPS page for browser-visible risks such as:

- credentials in page URLs, links, or credential-like route segments;
- authentication-like keys in web storage or JavaScript-readable cookies;
- sensitive forms using GET, insecure HTTP, or an unexpected origin;
- redirect candidates that require server-side validation;
- potential DOM injection sinks, clearly labelled as heuristic findings;
- mixed content and third-party scripts without integrity pins;
- unsandboxed third-party frames;
- missing or weak Content Security Policy;
- missing clickjacking, referrer, MIME-sniffing, Permissions Policy, and HSTS protections.

Every finding answers five questions:

1. What did Traceglass find?
2. How could an attacker abuse it?
3. What could happen?
4. How should the developer secure it?
5. How can the developer verify the fix?

The browser hardening score is calculated once per unique rule. A separate coverage result shows whether response headers were successfully inspected. Findings marked **Needs confirmation** are leads for developer review, not proof of exploitation.

## Permission and privacy model

Traceglass does not request browsing-history permission or permanent access to every website. Chrome's `activeTab` permission provides temporary access only after the user opens the extension and explicitly starts an audit. The `scripting` permission injects the passive auditor into that one active tab. Persistent host access is limited to localhost practice pages and the exact official Traceglass dashboard origin.

Saved locally on the device:

- page title;
- origin and path, without query strings or fragments and with credential-like route segments redacted;
- sanitized findings, scores, and controlled test evidence.

Never stored or uploaded:

- form values;
- credential values or token fragments;
- page body content;
- full query strings;
- exploit payload results from third-party systems.

The background worker validates and bounds audit data before storage. Ordinary target websites cannot read, restore, or erase extension history. The local receiver accepts requests only from the controlled Traceglass origin, stores field names and byte counts rather than values, rate-limits requests, and keeps at most 100 events.

## Install and run

Install Node.js 22 or newer and run `npm.cmd install` once from this folder.

1. Double-click `start-traceglass.cmd` to start the local practice website and receiver.
2. Open `chrome://extensions` in Chrome.
3. Turn on **Developer mode**, choose **Load unpacked**, and select the `extension` folder.
4. Open a website you own or are authorized to assess.
5. Select Traceglass and choose **Audit this page**.
6. Choose **Open full report** for the private extension-native report.
7. Apply a fix, reload the reviewed website, and choose **Audit again**.

If PowerShell blocks `npm.ps1`, use `npm.cmd` or the included launcher. After changing extension files, select **Reload** on `chrome://extensions` and refresh the reviewed page.

## Practice safely

- `http://localhost:3000/playground` is CampusCart, a realistic student storefront with controlled token exposure, cross-origin form, DOM-XSS, and redirect flaws. Audit the vulnerable implementation, run only the synthetic controls, switch to the corrected implementation, and audit again.
- `http://localhost:3000/lab` is the controlled local test guard. It verifies six browser-event rules using synthetic values and local destinations. The guard is restricted to the bundled app on port 3000 so it cannot alter an unrelated localhost project.

The hosted copies of these routes are intentionally inert. Controlled actions run only on localhost.

## Scope and limitations

Traceglass is a fast browser-side preflight, not a penetration test or a guarantee that a site is secure. It does not prove the security of server code, database authorization, APIs, dependency versions, cloud configuration, authentication design, or business logic. Use dedicated source, dependency, infrastructure, and authorized penetration testing alongside Traceglass before a high-risk production launch.

Use Traceglass only on websites you own or have explicit permission to assess. The product does not send exploit payloads, brute-force accounts, enumerate private resources, or attempt destructive actions.

## Release validation

```powershell
npm.cmd run lint
npm.cmd test
npm.cmd audit --audit-level=high
```

For a production-mode local run:

```powershell
npm.cmd run build
npm.cmd start
```

## Security reporting

If you find a security issue in Traceglass, do not include real credentials, personal data, or an exploit against a third-party website in the report. Provide the affected Traceglass version, the component, safe reproduction steps using synthetic data, expected behaviour, and observed behaviour to the project owner through the private project channel.
