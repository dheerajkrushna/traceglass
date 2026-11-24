import Image from "next/image";
import Link from "next/link";

export default function PrivacyPage() {
  return <main>
    <header className="topbar">
      <Link className="brand" href="/"><Image src="/traceglass-mark.png" width={28} height={28} alt=""/><b>TRACEGLASS</b></Link>
      <nav aria-label="Primary navigation"><Link href="/">Site audit</Link><Link href="/playground">Practice target</Link><Link href="/lab">Test bench</Link><Link className="active" href="/privacy">Privacy</Link></nav>
      <div className="recording"><span/>Local-first</div>
    </header>

    <section className="policy-hero">
      <p className="eyebrow">PRIVACY / PERMISSIONS / RETENTION</p>
      <h1>Your website stays your website.</h1>
      <p>Traceglass reviews only the page you explicitly choose. Reports are sanitized, stored in the extension on your device, and never sent to an analytics or scanning service.</p>
    </section>

    <section className="policy-grid">
      <article><span>01</span><h2>Stored locally</h2><p>Page title, origin and path, sanitized findings, score, coverage, and controlled localhost evidence. Query strings and fragments are removed.</p></article>
      <article><span>02</span><h2>Never retained</h2><p>Passwords, form values, tokens, token fragments, API keys, page body content, and unrelated browsing history.</p></article>
      <article><span>03</span><h2>Permission on click</h2><p>Temporary active-tab access starts only when you select <b>Audit this page</b>. Traceglass does not request permanent access to every website.</p></article>
      <article><span>04</span><h2>You control history</h2><p>Up to 30 audits and 10 controlled cases are stored on the device. Clear them from the extension report or dashboard whenever you choose.</p></article>
    </section>

    <section className="policy-scope"><div><p className="section-label">Permission rationale</p><dl><dt>activeTab</dt><dd>Temporarily inspect the selected page.</dd><dt>scripting</dt><dd>Start the passive auditor after explicit activation.</dd><dt>storage</dt><dd>Keep sanitized reports on the device.</dd><dt>Exact hosts</dt><dd>Connect only to the official dashboard and controlled localhost practice pages.</dd></dl></div><aside><strong>No hidden penetration testing.</strong><p>Traceglass requests no browsing-history or permanent all-sites permission. It sends no exploit payloads, performs no brute force, and makes no destructive requests.</p></aside></section>

    <footer className="policy-footer"><Link className="secondary" href="/">Return to dashboard</Link><p>Use only on websites you own or have explicit permission to assess.</p></footer>
  </main>;
}
