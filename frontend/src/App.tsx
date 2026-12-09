import { useState, useEffect, useRef, type FormEvent } from "react";
import { Link, NavLink, Route, Routes, useLocation } from "react-router-dom";
import {
  ShieldCheck,
  Shield,
  ArrowRight,
  ScanLine,
  LayoutDashboard,
  BookOpen,
  LockKeyhole,
  Globe,
  AlertTriangle,
  CheckCircle2,
  Copy,
  RotateCcw,
  Clock,
  ChevronDown,
  Trash2,
  LoaderCircle,
  ExternalLink,
  Info,
  Menu,
  X,
} from "lucide-react";
import { api, scan, type Report, type Stats, type Risk } from "./api";
const categories: Record<string, string> = {
  domain: "Domain & hostname",
  structure: "URL structure",
  patterns: "Phishing patterns",
  brand: "Brand impersonation",
  intelligence: "Threat intelligence",
};
const statuses: Record<string, string> = {
  NOT_CHECKED: "Not checked",
  NO_KNOWN_THREAT: "No known match",
  PROVIDER_UNAVAILABLE: "Provider unavailable",
  THREAT_FOUND: "Threat found",
};
const fmt = (value: unknown) =>
  value === null || value === undefined
    ? "Not available"
    : typeof value === "boolean"
      ? value
        ? "Yes"
        : "No"
      : String(value);
function Logo() {
  return (
    <Link className="logo" to="/">
      <span className="logomark">
        <ShieldCheck size={21} />
      </span>
      <span>
        Link<span className="logo-accent">Shield</span>
        <small>SECURITY ANALYZER</small>
      </span>
    </Link>
  );
}
function Shell() {
  const [menu, setMenu] = useState(false);
  const loc = useLocation();
  useEffect(() => {
    setMenu(false);
  }, [loc.pathname]);
  return (
    <>
      <a className="skip" href="#main">
        Skip to content
      </a>
      <header>
        <div className="nav">
          <Logo />
          <button
            className="menu iconbtn"
            aria-label={menu ? "Close navigation" : "Open navigation"}
            aria-expanded={menu}
            onClick={() => setMenu(!menu)}
          >
            {menu ? <X /> : <Menu />}
          </button>
          <nav aria-label="Primary" className={menu ? "open" : ""}>
            <NavLink end to="/">
              <ScanLine size={17} /> Scanner
            </NavLink>
            <NavLink to="/dashboard">
              <LayoutDashboard size={17} /> History
            </NavLink>
            <NavLink to="/methodology">
              <BookOpen size={17} /> Methodology
            </NavLink>
          </nav>
          <span className="nav-status">
            <span /> Passive analysis
          </span>
        </div>
      </header>
      <main id="main" tabIndex={-1}>
        <Routes>
          <Route path="/" element={<Scanner />} />
          <Route path="/scanner" element={<Scanner />} />
          <Route path="/dashboard" element={<Dashboard />} />
          <Route path="/methodology" element={<Methodology />} />
          <Route
            path="*"
            element={
              <div className="empty">
                <h1>Page not found</h1>
                <Link className="primary" to="/">
                  Return to scanner
                </Link>
              </div>
            }
          />
        </Routes>
      </main>
      <footer>
        <div>
          <Logo />
          <p>Analyze links without opening them.</p>
        </div>
        <p>Risk assessments are advisory, not guarantees.</p>
        <Link to="/methodology">
          Privacy & methodology <ArrowRight size={14} />
        </Link>
      </footer>
    </>
  );
}
function Scanner() {
  const [url, setUrl] = useState(""),
    [save, setSave] = useState(false),
    [intel, setIntel] = useState(false),
    [loading, setLoading] = useState(false),
    [error, setError] = useState(""),
    [report, setReport] = useState<Report | null>(null);
  const resultRef = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    if (report) resultRef.current?.focus();
  }, [report]);
  async function submit(e: FormEvent) {
    e.preventDefault();
    if (loading) return;
    setError("");
    setReport(null);
    setLoading(true);
    try {
      setReport(await scan(url.trim(), save, intel));
    } catch (e) {
      setError(e instanceof Error ? e.message : "Unable to analyze the URL.");
    } finally {
      setLoading(false);
    }
  }
  function reset() {
    setReport(null);
    setUrl("");
    setError("");
    setSave(false);
    setIntel(false);
    document.getElementById("url")?.focus();
  }
  return (
    <>
      <section className={report ? "hero compact" : "hero"}>
        <div className="eyebrow">
          <span className="indicator" /> URL THREAT ASSESSMENT
        </div>
        <h1>
          Think before <br />
          you <span>click.</span>
        </h1>
        <p>
          Understand suspicious links before opening them. Get an explainable
          risk assessment from multiple security signals, without visiting the
          destination.
        </p>
      </section>
      <section className="scan-card panel" aria-label="Scan a URL">
        <div className="card-heading">
          <div className="square">
            <ScanLine size={23} />
          </div>
          <div>
            <h2>Analyze a link</h2>
            <p>Paste an absolute HTTP or HTTPS URL below.</p>
          </div>
        </div>
        <form onSubmit={submit}>
          <label htmlFor="url">URL to analyze</label>
          <div className="inputrow">
            <div className="inputwrap">
              <Globe size={20} />
              <input
                id="url"
                type="text"
                autoComplete="off"
                autoCapitalize="none"
                spellCheck={false}
                placeholder="https://example.com"
                required
                maxLength={4096}
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                disabled={loading}
                aria-describedby="url-note"
              />
            </div>
            <button className="primary" disabled={loading || !url.trim()}>
              {loading ? (
                <LoaderCircle className="spin" size={19} />
              ) : (
                <ScanLine size={19} />
              )}{" "}
              {loading ? "Analyzing…" : "Analyze URL"}
            </button>
          </div>
          <p className="hint" id="url-note">
            <LockKeyhole size={14} /> Links are never opened or followed by
            LinkShield.
          </p>
          <div className="options">
            <label className="check">
              <input
                type="checkbox"
                checked={save}
                disabled={loading}
                onChange={(e) => setSave(e.target.checked)}
              />
              <span>
                <strong>Save to private history</strong>
                <small>
                  Only redacted findings and measurements; 30-day retention.
                </small>
              </span>
            </label>
            <label className="check">
              <input
                type="checkbox"
                checked={intel}
                disabled={loading}
                onChange={(e) => setIntel(e.target.checked)}
              />
              <span>
                <strong>Check external reputation</strong>
                <small>
                  Shares only the origin (scheme, host and port) with URLhaus,
                  if configured.
                </small>
              </span>
            </label>
          </div>
        </form>
        {error && (
          <div className="alert" role="alert">
            <AlertTriangle size={20} />
            <div>
              <strong>Analysis unsuccessful</strong>
              <p>{error}</p>
            </div>
          </div>
        )}
      </section>
      {loading && (
        <section className="panel loading" role="status">
          <LoaderCircle className="spin" size={26} />
          <div>
            <h2>Analyzing URL signals</h2>
            <p>
              Checking structure and configured reputation sources. This does
              not visit the link.
            </p>
          </div>
        </section>
      )}
      {report ? (
        <section className="results" aria-label="Analysis report">
          <div className="section-heading">
            <div>
              <p className="eyebrow">ANALYSIS COMPLETE</p>
              <h2 tabIndex={-1} ref={resultRef}>
                Security report
              </h2>
            </div>
            <button className="secondary" onClick={reset}>
              <RotateCcw size={17} /> New scan
            </button>
          </div>
          <ReportView report={report} />
        </section>
      ) : (
        !loading && (
          <section className="signals">
            <h2>What LinkShield checks</h2>
            <div className="signal-grid">
              {[
                [
                  Globe,
                  "Domain identity",
                  "Unusual naming, IP addresses and internationalized domains.",
                ],
                [
                  Shield,
                  "Phishing indicators",
                  "Misleading URL patterns, redirect parameters and brand lookalikes.",
                ],
                [
                  LockKeyhole,
                  "Privacy by design",
                  "No target browsing. External lookup and history are optional.",
                ],
              ].map(([Icon, title, desc]) => {
                const I = Icon as typeof Globe;
                return (
                  <div className="panel signal" key={String(title)}>
                    <I size={21} />
                    <h3>{String(title)}</h3>
                    <p>{String(desc)}</p>
                  </div>
                );
              })}
            </div>
            <p className="disclaimer">
              <Info size={17} /> An absence of detected threats does not
              guarantee that a URL is safe.
            </p>
          </section>
        )
      )}
    </>
  );
}
function Badge({ risk }: { risk: Risk }) {
  return (
    <span className={"badge " + risk.toLowerCase()}>
      <span />
      {risk.charAt(0) + risk.slice(1).toLowerCase()} risk
    </span>
  );
}
function ReportView({ report: r }: { report: Report }) {
  const [copy, setCopy] = useState("");
  async function copyReport() {
    try {
      await navigator.clipboard.writeText(JSON.stringify(r, null, 2));
      setCopy("Report copied.");
    } catch {
      setCopy("Clipboard unavailable. Select and copy the report manually.");
    }
  }
  return (
    <div className="report">
      <div className="report-grid">
        <article className="panel score">
          <div className="cardtop">
            <span>RISK ASSESSMENT</span>
            <Badge risk={r.risk_level} />
          </div>
          <div className={"gauge " + r.risk_level.toLowerCase()}>
            <svg
              viewBox="0 0 160 160"
              role="img"
              aria-label={r.risk_score + " out of 100"}
            >
              <circle cx="80" cy="80" r="65" className="track" />
              <circle
                cx="80"
                cy="80"
                r="65"
                className="meter"
                strokeDasharray={408.41}
                strokeDashoffset={408.41 * (1 - r.risk_score / 100)}
                transform="rotate(-90 80 80)"
              />
            </svg>
            <div>
              <strong>{r.risk_score}</strong>
              <span>/ 100</span>
            </div>
          </div>
          <h3>{r.hostname}</h3>
          <p>
            <Clock size={14} /> {new Date(r.scanned_at).toLocaleString()}
          </p>
          <p className="muted">Heuristic score, not a probability.</p>
          <button className="secondary full" onClick={copyReport}>
            <Copy size={16} /> Copy report
          </button>
          <span role="status" className="hint">
            {copy}
          </span>
        </article>
        <article className="panel breakdown">
          <h3>Security signal breakdown</h3>
          <p>Each category contributes up to its configured limit.</p>
          {Object.entries(r.breakdown).map(([key, value]) => (
            <div className="barrow" key={key}>
              <div>
                <span>{categories[key]}</span>
                <strong>
                  {value} / {r.category_limits[key]}
                </strong>
              </div>
              <progress
                aria-label={categories[key]}
                max={r.category_limits[key]}
                value={value}
              />
            </div>
          ))}
          {r.confirmed_match_adjustment > 0 && (
            <p className="alert">
              Confirmed match adjustment: +{r.confirmed_match_adjustment}{" "}
              points.
            </p>
          )}
          <div className="intel">
            <ShieldCheck size={18} />
            <div>
              <strong>
                External reputation: {statuses[r.intelligence_status]}
              </strong>
              <p>
                {r.intelligence
                  .map(
                    (i) =>
                      i.provider +
                      " · " +
                      statuses[i.status] +
                      (i.reason ? " · " + i.reason : "") +
                      (i.scope ? " · " + i.scope : ""),
                  )
                  .join("; ")}
              </p>
              <p>Report generated {new Date(r.scanned_at).toLocaleString()}. A no-match result means only that URLhaus did not list the checked origin; it does not establish that the submitted URL is safe.</p>
            </div>
          </div>
        </article>
      </div>
      <article className="panel findings">
        <div className="section-heading">
          <h3>Detected indicators</h3>
          <span className="count">{r.findings.length} found</span>
        </div>
        {r.findings.length === 0 ? (
          <div className="empty inline">
            <CheckCircle2 size={26} />
            <h3>No indicators detected</h3>
            <p>
              No configured heuristic matched this URL. This does not establish
              that it is safe.
            </p>
          </div>
        ) : (
          r.findings.map((f) => (
            <div className="finding" key={f.id}>
              <div className="finding-icon">
                <AlertTriangle size={19} />
              </div>
              <div>
                <div className="finding-top">
                  <h4>{f.title}</h4>
                  <span className={"severity " + f.severity}>{f.severity}</span>
                </div>
                <small className="evidence-source">Evidence source: {f.source || "local heuristic"}</small>
                <p>{f.description}</p>
                <small>{f.evidence}</small>
                <p className="action">{f.action}</p>
              </div>
              <span className="points">+{f.points}</span>
            </div>
          ))
        )}
      </article>
      <div className="report-grid">
        <article className="panel">
          <h3>Recommended actions</h3>
          <ul className="recommend">
            {r.recommendations.map((x) => (
              <li key={x}>
                <CheckCircle2 size={17} />
                {x}
              </li>
            ))}
          </ul>
        </article>
        <article className="panel">
          <details>
            <summary>
              Technical details <ChevronDown size={18} />
            </summary>
            <p className="hint">
              Raw paths, query values, credentials and fragments are omitted to
              protect privacy.
            </p>
            <dl>
              {Object.entries(r.feature_summary).map(([k, v]) => (
                <div key={k}>
                  <dt>{k.replaceAll("_", " ")}</dt>
                  <dd>{fmt(v)}</dd>
                </div>
              ))}
            </dl>
          </details>
        </article>
      </div>
      <p className="disclaimer">
        <Info size={17} />
        {r.disclaimer}
      </p>
    </div>
  );
}
function Dashboard() {
  const [rows, setRows] = useState<Report[]>([]),
    [stats, setStats] = useState<Stats | null>(null),
    [loading, setLoading] = useState(true),
    [error, setError] = useState(""),
    [detail, setDetail] = useState<Report | null>(null),
    [busy, setBusy] = useState(""),
    [offset, setOffset] = useState(0);
  async function load(page = offset) {
    setLoading(true);
    setError("");
    try {
      const [a, b] = await Promise.all([
        api<{ items: Report[] }>("/history?limit=20&offset=" + page, {}, true),
        api<Stats>("/stats", {}, true),
      ]);
      setRows(a.items);
      setStats(b);
      setOffset(page);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not load history.");
    } finally {
      setLoading(false);
    }
  }
  useEffect(() => {
    void load(0);
  }, []);
  async function remove(id: string) {
    if (!window.confirm("Delete this saved scan permanently?")) return;
    setBusy(id);
    try {
      await api("/history/" + id, { method: "DELETE" }, true);
      if (detail?.scan_id === id) setDetail(null);
      await load(0);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Unable to delete scan.");
    } finally {
      setBusy("");
    }
  }
  async function open(id: string) {
    setBusy(id);
    setError("");
    try {
      setDetail(await api<Report>("/history/" + id, {}, true));
    } catch (e) {
      setError(e instanceof Error ? e.message : "Unable to load report.");
    } finally {
      setBusy("");
    }
  }
  return (
    <section className="page">
      <p className="eyebrow">YOUR WORKSPACE</p>
      <div className="section-heading">
        <div>
          <h1>Scan history</h1>
          <p>
            Private, opted-in scans for this browser. No raw URLs are retained.
          </p>
        </div>
        <Link to="/" className="primary">
          <ScanLine size={18} /> New scan
        </Link>
      </div>
      {error && (
        <div role="alert" className="alert">
          {error}
          <button onClick={() => load(0)} className="secondary">
            Retry
          </button>
        </div>
      )}
      {loading ? (
        <div className="panel loading" role="status">
          <LoaderCircle className="spin" /> Loading history…
        </div>
      ) : (
        stats && (
          <>
            <div className="stats">
              {[
                ["Saved scans", stats.total],
                ["Low risk", stats.distribution.LOW],
                ["Moderate risk", stats.distribution.MODERATE],
                [
                  "High / critical",
                  stats.distribution.HIGH + stats.distribution.CRITICAL,
                ],
              ].map(([k, v]) => (
                <article className="panel stat" key={k}>
                  <p>{k}</p>
                  <strong>{v}</strong>
                </article>
              ))}
            </div>
            {stats.total === 0 ? (
              <article className="panel empty">
                <Clock size={38} />
                <h2>No saved scans yet</h2>
                <p>
                  Enable private history on your next scan to see results here.
                  Scans are not saved by default.
                </p>
                <Link className="primary" to="/">
                  Analyze a link <ArrowRight size={17} />
                </Link>
              </article>
            ) : (
              <>
                <div className="report-grid">
                  <article className="panel breakdown">
                    <h3>Risk distribution</h3>
                    {Object.entries(stats.distribution).map(([risk, count]) => (
                      <div className="barrow" key={risk}>
                        <div>
                          <span>{risk}</span>
                          <strong>{count}</strong>
                        </div>
                        <progress
                          aria-label={risk}
                          max={stats.total || 1}
                          value={count}
                        />
                      </div>
                    ))}
                  </article>
                  <article className="panel">
                    <h3>Most common indicators</h3>
                    {stats.common.length ? (
                      stats.common.map((x) => (
                        <div className="common" key={x.title}>
                          {x.title}
                          <strong>{x.count}</strong>
                        </div>
                      ))
                    ) : (
                      <p>No indicators in saved scans.</p>
                    )}
                  </article>
                </div>
                <article className="panel history">
                  <h3>Recent scans</h3>
                  {rows.map((r) => (
                    <div className="historyrow" key={r.scan_id}>
                      <div>
                        <strong>
                          {new Date(r.scanned_at).toLocaleString()}
                        </strong>
                        <small>
                          Redacted report · {r.findings.length} indicators
                        </small>
                      </div>
                      <Badge risk={r.risk_level} />
                      <strong>{r.risk_score}/100</strong>
                      <button
                        className="secondary"
                        disabled={!!busy}
                        onClick={() => open(r.scan_id)}
                      >
                        View
                      </button>
                      <button
                        className="iconbtn danger"
                        disabled={!!busy}
                        aria-label={
                          "Delete scan from " +
                          new Date(r.scanned_at).toLocaleString()
                        }
                        onClick={() => remove(r.scan_id)}
                      >
                        <Trash2 size={18} />
                      </button>
                    </div>
                  ))}
                  <div className="pagination">
                    <button
                      className="secondary"
                      disabled={offset === 0}
                      onClick={() => load(Math.max(0, offset - 20))}
                    >
                      Previous
                    </button>
                    <span>
                      {offset + 1}–{offset + rows.length} of {stats.total}
                    </span>
                    <button
                      className="secondary"
                      disabled={offset + rows.length >= stats.total}
                      onClick={() => load(offset + 20)}
                    >
                      Next
                    </button>
                  </div>
                </article>
              </>
            )}
            {detail && (
              <>
                <div className="section-heading">
                  <h2>Saved report</h2>
                  <button className="secondary" onClick={() => setDetail(null)}>
                    Close
                  </button>
                </div>
                <ReportView report={detail} />
              </>
            )}
          </>
        )
      )}
    </section>
  );
}
function Methodology() {
  return (
    <section className="page prose">
      <p className="eyebrow">TRANSPARENCY</p>
      <h1>How LinkShield works</h1>
      <p className="lead">
        An explainable framework for evaluating suspicious URLs through passive
        analysis rather than visiting destinations.
      </p>
      <div className="panel">
        <h2>Five security signals</h2>
        {Object.entries(categories).map(([k, v], i) => (
          <div className="method-row" key={k}>
            <strong>{v}</strong>
            <span>{[25, 20, 20, 20, 15][i]} points maximum</span>
          </div>
        ))}
        <p>
          Individual rules add weighted points capped within each category. A
          confirmed provider match raises a score to at least 75. The score is
          not a calibrated likelihood of phishing.
        </p>
        <div className="risk-scale">
          {(["LOW", "MODERATE", "HIGH", "CRITICAL"] as Risk[]).map(
            (risk, i) => (
              <div key={risk}>
                <Badge risk={risk} />
                <small>{["0–24", "25–49", "50–74", "75–100"][i]}</small>
              </div>
            ),
          )}
        </div>
      </div>
      <div className="panel">
        <h2>Privacy and data handling</h2>
        <p>
          Submitted links are processed in memory. Scan history is disabled by
          default. Opting in stores a redacted report without raw URLs,
          hostnames, paths, query values or credentials, for up to 30 days and
          at most 200 entries per browser key (10,000 total across the service).
          Expired records are purged at startup, hourly while running, and when
          history is accessed or saved. Delete any saved report from history.
        </p>
        <p>
          History uses a random browser-held key. Clearing browser data removes
          access to saved reports. Do not share this key.
        </p>
        <h3>Optional reputation lookup</h3>
        <p>
          If enabled and configured, the URLhaus lookup receives only the
          normalized origin, including the host. No path, query, fragment or
          credentials are transmitted. A negative origin lookup does not rule
          out malicious URLs at other paths. Provider terms and privacy rules
          apply.
        </p>
        <a
          href="https://urlhaus.abuse.ch/api/"
          target="_blank"
          rel="noopener noreferrer"
        >
          URLhaus documentation <ExternalLink size={14} />
        </a>
      </div>
      <div className="panel">
        <h2>Limitations and responsible use</h2>
        <p>
          LinkShield does not fetch pages, resolve target DNS, follow redirects,
          inspect certificates or execute content. Brand comparisons and lexical
          rules may miss threats or flag legitimate sites. Internationalized
          domains and HTTPS are not inherently suspicious or safe. A match is
          evidence about the checked representation, not a guarantee of current
          content.
        </p>
        <p>
          An absence of detected threats does not guarantee that a URL is safe.
          Verify unexpected payment or password requests through an independent
          trusted channel.
        </p>
      </div>
    </section>
  );
}
export default Shell;
