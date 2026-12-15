# Traceglass

### Security preflight for the websites students build

Traceglass is a privacy-first Chrome extension and local dashboard that turns a security review into a practical fix-and-retest loop. It helps students and developers assess websites they own—especially AI-assisted builds—without requiring a full penetration-testing toolkit.

![Traceglass dashboard](docs/dashboard.png)

The product explains **what was found, how it could be abused, what the impact is, how to fix it, and how to verify the fix**. It is intentionally passive for real websites and uses synthetic, localhost-only scenarios for demonstrations.

## Why this project matters

AI makes it easy to ship a website quickly. It does not guarantee that the result handles tokens, forms, browser policies, redirects, or third-party content safely. Traceglass makes those browser-visible risks understandable at the moment a developer can still fix them.

This project demonstrates:

- product thinking: a permission-on-click workflow instead of an always-on tracker;
- applied web security: browser signals mapped to OWASP and CWE references;
- privacy engineering: sanitized local history with no page-body, form-value, or credential storage;
- safe security education: a vulnerable practice target and controlled synthetic event guard;
- end-to-end delivery: Manifest V3 extension, React/Vite dashboard, local receiver, tests, and release packaging.

## Product workflow

```mermaid
flowchart LR
    A[Open an authorized page] --> B[Click Audit this page]
    B --> C[Passive browser checks]
    C --> D[Sanitize findings]
    D --> E[Score and explain]
    E --> F[Apply the recommended fix]
    F --> G[Reload and audit again]
    G --> H[Compare the result]
```

## Architecture

```mermaid
flowchart TB
    Tab[Active browser tab]
    Content[content.js + auditor.js<br/>DOM, URL, forms, storage, cookies]
    Worker[Manifest V3 service worker<br/>permissions, validation, storage]
    Store[(chrome.storage.local)]
    Dashboard[Traceglass dashboard<br/>localhost:3000]
    Guard[Controlled test guard<br/>localhost:3000/lab]
    Receiver[Local receiver API<br/>localhost:4000]

    Tab --> Content
    Content <--> Worker
    Worker --> Store
    Worker <--> Dashboard
    Guard --> Receiver
    Receiver --> Dashboard
```

## What it checks

After the user explicitly chooses **Audit this page**, Traceglass performs non-destructive checks on the current HTTP/HTTPS page:

| Area | Examples |
| --- | --- |
| Secret exposure | Tokens in URLs, links, or credential-like paths |
| Browser storage | Authentication-like values in web storage or JavaScript-readable cookies |
| Forms | GET submissions, insecure HTTP, or unexpected cross-origin destinations |
| Navigation | External redirect parameters that need server-side validation |
| DOM safety | Clearly labelled heuristic indicators for unsafe HTML sinks |
| Third-party content | Mixed content, missing script integrity, unsandboxed frames |
| Response policy | CSP, frame protection, Referrer-Policy, MIME sniffing, Permissions-Policy, and HSTS |

Each finding includes severity, confidence, evidence, possible attacker abuse, impact, a concrete fix, and a verification condition. Heuristic findings are presented as leads for developer review—not proof of exploitation.

## Score and coverage

The score begins at 100 and is reduced once per unique rule:

- High: −22
- Medium: −10
- Low: −3
- Informational: 0

Coverage is shown separately. A partial header response is not silently treated as a clean result; the report explains that the score is provisional until response headers can be inspected.

## Safe practice environments

- `http://localhost:3000/playground` — CampusCart, a realistic student storefront with intentionally vulnerable and corrected modes. It demonstrates token exposure, cross-origin forms, DOM-XSS heuristics, and redirect validation using synthetic data.
- `http://localhost:3000/lab` — a controlled local test guard that records synthetic browser events and responses without attacking an external system.

The hosted copies of these routes are inert. The controlled actions run only on the bundled localhost pages.

## Quick start on Windows

Requirements: Node.js `>=22.13.0`, Google Chrome, and a website you own or are authorized to assess.

```powershell
cd "<repo-folder>"
npm.cmd install
npm.cmd run build
.\start-traceglass.cmd
```

Open **http://localhost:3000/**. Port `3000` is the dashboard; port `4000` is the local receiver API.

Load the extension once:

1. Open `chrome://extensions`.
2. Enable **Developer mode**.
3. Choose **Load unpacked**.
4. Select the repository's `extension` folder.
5. Open an authorized page, click the Traceglass extension, and choose **Audit this page**.
6. Use **Open full report**, fix a finding, reload the page, and audit again.

If PowerShell blocks `npm.ps1`, use `npm.cmd` exactly as shown above. After changing extension files, press **Reload** on `chrome://extensions` and refresh the page being reviewed.

## Three-minute demo

```mermaid
sequenceDiagram
    participant Dev as Student developer
    participant Ext as Traceglass extension
    participant Site as Practice target
    participant UI as Dashboard

    Dev->>Site: Open vulnerable CampusCart mode
    Dev->>Ext: Audit this page
    Ext->>Site: Read passive browser-visible signals
    Ext->>UI: Save sanitized findings locally
    UI-->>Dev: Score, evidence, attacker story, fix
    Dev->>Site: Switch to corrected mode and reload
    Dev->>Ext: Audit this page again
    UI-->>Dev: Compare improved result
```

## Privacy and security boundaries

Traceglass uses Chrome's `activeTab` permission so the user grants access only when starting an audit. It stores locally:

- page title, origin, and sanitized path;
- sanitized findings, score, and coverage;
- controlled localhost evidence.

It does not store or upload form values, credential values, page-body content, full query strings, or third-party exploit results. The receiver records only synthetic event metadata, field names, and byte counts, accepts controlled origins, rate-limits requests, and retains at most 100 events.

Use Traceglass only on systems you own or have explicit permission to assess. It is a browser-side preflight, not a complete penetration test: it does not prove the security of server code, APIs, databases, dependencies, cloud configuration, authentication, authorization, or business logic.

## Repository map

```text
app/                  Dashboard, practice target, lab, privacy page
extension/             Chrome Manifest V3 extension and auditor
receiver/              Local synthetic event API
tests/                 Render, receiver, history, and extension tests
docs/dashboard.png     Product UI preview
start-traceglass.cmd   Windows production launcher
```

## Validation

```powershell
npm.cmd run lint
npm.cmd test
npm.cmd audit --audit-level=high
```

`npm.cmd test` builds the production bundle before running the test suite. The project also includes a production launcher for a clean local demo.

## Future direction

- optional authenticated review flows with explicit consent;
- dependency and source-code checks alongside browser checks;
- CI/CD report generation for student projects;
- team dashboards with privacy-preserving, sanitized evidence;
- more OWASP-aligned checks and fix verification recipes.

## Security reporting

Do not include real credentials, personal data, or attacks against third-party systems in a report. Include the Traceglass version, affected component, safe synthetic reproduction steps, expected behavior, and observed behavior through a private project channel.
