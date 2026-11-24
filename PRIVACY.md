# Traceglass privacy notice

Traceglass performs a passive browser-side review only after the user explicitly selects **Audit this page**.

## Data stored locally

- The reviewed page title.
- The page origin and path, with query strings and fragments removed and credential-like route segments redacted.
- Sanitized findings, scores, coverage, and controlled localhost test evidence.

Audit history is kept in Chrome extension storage on the user's device. Up to 30 audits, 10 controlled cases, and 80 events in the active controlled case are retained. The user can clear audit and case history from Traceglass.

## Data never stored or uploaded

- Form values.
- Passwords, access tokens, session tokens, API keys, or credential fragments.
- Full query strings.
- Page body content.
- Browsing history outside pages the user explicitly audits.

Traceglass has no analytics, advertising, telemetry, or remote data-collection service. Opening the hosted dashboard loads the Traceglass website, but saved reports remain in the extension and are exposed only to the exact official dashboard origin or the extension-native report.

## Permissions

- `activeTab`: temporary access to the current tab after the user starts an audit.
- `scripting`: injects the passive auditor into that explicitly selected tab.
- `storage`: retains sanitized reports on the user's device.
- Localhost host access: enables the included controlled practice target and local test guard.
- Official dashboard host access: connects saved findings to the exact deployed Traceglass dashboard.

Traceglass does not request browsing-history permission or permanent access to all websites.
