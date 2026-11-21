# Traceglass

Traceglass is a local-first website security companion for students and developers building web projects with AI-assisted tools. It helps them review browser-side security before submission or deployment, understand the evidence behind each finding, apply a concrete fix, and retest the page.

The Chrome extension is the product. The included website provides the findings dashboard and a controlled test bench.

## What the extension does

On a localhost or `127.0.0.1` website that the user owns, **Audit this page** performs safe, non-destructive checks for:

- sensitive tokens exposed in the current URL;
- login or payment forms submitting to another origin;
- links that accept an untrusted redirect destination;
- potential unsafe DOM HTML injection sinks;
- insecure resources loaded by an HTTPS page;
- a missing Content Security Policy;
- missing clickjacking protection;
- a missing Referrer Policy; and
- missing MIME-sniffing protection.

Each finding includes evidence with sensitive values removed, a plain-language risk explanation, an exact remediation example, and OWASP/CWE references. The extension stores audits locally and does not upload page content, form values, tokens, or full query strings.

Live protection also detects and contains high-confidence browser actions while the developer tests a site. The test bench safely verifies token leakage, cross-origin form submission, script data leakage, unexpected framing, CORS policy review, and open redirects using synthetic values.

## Current scope

Traceglass audits only local development websites. Its connection bridge also supports the official hosted Traceglass dashboard so locally stored findings can be displayed there. It is a fast browser-side review, not a complete penetration test, source-code scanner, dependency audit, or guarantee that a website is secure. Use it only on websites you own or have permission to assess.

## Run Traceglass

Install Node.js 22 or newer and run `npm.cmd install` once from this folder.

1. Double-click `start-traceglass.cmd` to start the dashboard and local receiver.
2. Open `chrome://extensions` in Chrome.
3. Turn on **Developer mode**, choose **Load unpacked**, and select the `extension` folder.
4. Open the localhost website you want to review.
5. Select Traceglass and choose **Audit this page**.
6. Open the findings dashboard, apply a recommended fix, refresh the website, and choose **Audit again**.

The dashboard is available at `http://localhost:3000`. The safe product test bench is at `http://localhost:3000/lab`.

The deliberately vulnerable target is available at `http://localhost:3000/playground`. It behaves like a small AI-generated student storefront and includes four controlled flaws: cross-origin checkout submission, token exposure, a harmless DOM-XSS probe, and an open redirect. Run an audit in vulnerable mode, try the synthetic exploits, switch to the corrected implementation, and audit again to compare the security score.

If PowerShell blocks `npm.ps1`, use:

```powershell
npm.cmd run traceglass
```

After changing extension code, select **Reload** for Traceglass on `chrome://extensions`, then refresh the website being reviewed.

## Demo workflow

1. Open a deliberately incomplete localhost project and run **Audit this page**.
2. Open one finding and show its evidence, risk explanation, and fix.
3. Apply or explain the recommended header or code change.
4. Reload the website and run **Audit again**.
5. Use the test bench to prove one live containment rule, then inspect its four-event trail.
6. Export the audit JSON or live-case HTML report.

## Validate a release

```powershell
npm.cmd run lint
npm.cmd test
```

For a production-mode local run:

```powershell
npm.cmd run build
npm.cmd start
```

Press `Ctrl+C` once to stop both local services.
