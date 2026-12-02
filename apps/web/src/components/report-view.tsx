"use client";

import { type CSSProperties, useMemo, useSyncExternalStore } from "react";
import Link from "next/link";
import {
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  CheckCircle2,
  CircleCheckBig,
  CircleX,
  Download,
  FileJson,
  Fingerprint,
  GitCompareArrows,
  Info,
  Minus,
  Plus,
  Printer,
  ScanSearch,
  ShieldAlert,
} from "lucide-react";

import {
  AnalysisReport,
  ComparisonReport,
  comparisonDifferenceCount,
  comparisonVerdict,
  componentCount,
  formatBytes,
} from "@/lib/report";

const severityIcon = {
  critical: ShieldAlert,
  high: AlertTriangle,
  medium: AlertTriangle,
  low: Info,
  info: CheckCircle2,
};

function downloadJson(report: AnalysisReport) {
  const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `${report.metadata.package_name}-apkinspector-report.json`;
  link.click();
  URL.revokeObjectURL(url);
}

function downloadComparisonJson(comparison: ComparisonReport) {
  const blob = new Blob([JSON.stringify(comparison, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `${comparison.submitted.metadata.package_name}-comparison.json`;
  link.click();
  URL.revokeObjectURL(url);
}

function shortHash(value: string) {
  return `${value.slice(0, 12)}…${value.slice(-8)}`;
}

function certificateSummary(report: AnalysisReport) {
  const fingerprint = report.metadata.signing.certificates[0]?.sha256;
  return fingerprint ? shortHash(fingerprint) : "Unsigned or unavailable";
}

function ComparisonFileCard({ label, report }: { label: string; report: AnalysisReport }) {
  return (
    <article className="comparison-file-card">
      <p className="section-kicker">{label}</p>
      <h2>{report.filename}</h2>
      <code>{report.metadata.package_name}</code>
      <dl>
        <div><dt>Version</dt><dd>{report.metadata.version_name ?? "Unknown"} ({report.metadata.version_code ?? "—"})</dd></div>
        <div><dt>Risk score</dt><dd>{report.risk.score}/100 · {report.risk.rating}</dd></div>
        <div><dt>SHA-256</dt><dd title={report.sha256}>{shortHash(report.sha256)}</dd></div>
      </dl>
    </article>
  );
}

function DifferenceSection({
  title,
  changes = [],
  added = [],
  removed = [],
}: {
  title: string;
  changes?: string[];
  added?: string[];
  removed?: string[];
}) {
  if (!changes.length && !added.length && !removed.length) return null;
  return (
    <article className="difference-section">
      <div className="difference-heading"><h3>{title}</h3><span>{changes.length + added.length + removed.length}</span></div>
      <ul>
        {changes.map((item) => <li className="changed" key={item}><ArrowRight aria-hidden="true" /><span>{item}</span></li>)}
        {added.map((item) => <li className="added" key={`added-${item}`}><Plus aria-hidden="true" /><span><strong>Added</strong>{item}</span></li>)}
        {removed.map((item) => <li className="removed" key={`removed-${item}`}><Minus aria-hidden="true" /><span><strong>Removed</strong>{item}</span></li>)}
      </ul>
    </article>
  );
}

function ComparisonView({ comparison }: { comparison: ComparisonReport }) {
  const verdict = comparisonVerdict(comparison);
  const differenceCount = comparisonDifferenceCount(comparison);
  const differences = comparison.differences;
  const submitted = comparison.submitted;
  const reference = comparison.reference;
  const identityChanges = [
    ...(!differences.package_name_matches
      ? [`Package name: ${reference.metadata.package_name} → ${submitted.metadata.package_name}`]
      : []),
    ...(!differences.signing_certificate_matches
      ? [`Signing certificate: ${certificateSummary(reference)} → ${certificateSummary(submitted)}`]
      : []),
  ];
  const scoreChanges = differences.risk_score_delta !== 0
    ? [`Risk score: ${reference.risk.score}/100 → ${submitted.risk.score}/100 (${differences.risk_score_delta > 0 ? "+" : ""}${differences.risk_score_delta})`]
    : [];
  const verdictCopy = {
    identical: {
      title: "The APKs are identical",
      body: "Both uploads have the same SHA-256 hash, so they contain the same file bytes.",
    },
    similar: {
      title: "The APKs are similar",
      body: "The file hashes differ, but no security-relevant difference was found in the compared attributes.",
    },
    different: {
      title: "The APKs are different",
      body: `${differenceCount} security-relevant ${differenceCount === 1 ? "difference was" : "differences were"} found. Review the exact changes below.`,
    },
  }[verdict];
  const VerdictIcon = verdict === "different" ? CircleX : CircleCheckBig;

  return (
    <main className="report-page comparison-page">
      <header className="report-nav">
        <Link href="/" className="brand"><span className="brand-mark"><ScanSearch aria-hidden="true" /></span><span>APKInspector</span></Link>
        <div className="report-actions">
          <button type="button" onClick={() => downloadComparisonJson(comparison)}><FileJson aria-hidden="true" /> Export comparison</button>
          <button type="button" className="primary-action" onClick={() => window.print()}><Printer aria-hidden="true" /> Print or save PDF</button>
        </div>
      </header>

      <div className="report-container">
        <Link href="/" className="back-link"><ArrowLeft aria-hidden="true" /> New comparison</Link>
        <section className={`comparison-hero ${verdict}`}>
          <div className="comparison-verdict-icon"><VerdictIcon aria-hidden="true" /></div>
          <div>
            <p className="section-kicker">Trusted APK comparison complete</p>
            <h1>{verdictCopy.title}</h1>
            <p>{verdictCopy.body}</p>
          </div>
          {comparison.possible_repackaging && <span className="repackaging-badge"><ShieldAlert aria-hidden="true" /> Possible repackaging</span>}
        </section>

        <section className="comparison-checks" aria-label="Comparison summary">
          <div className={differences.identical_file ? "match" : "mismatch"}><span>File content</span><strong>{differences.identical_file ? "Exact match" : "Different hash"}</strong></div>
          <div className={differences.package_name_matches ? "match" : "mismatch"}><span>Package name</span><strong>{differences.package_name_matches ? "Matches" : "Different"}</strong></div>
          <div className={differences.signing_certificate_matches ? "match" : "mismatch"}><span>Signing identity</span><strong>{differences.signing_certificate_matches ? "Matches" : "Different"}</strong></div>
        </section>

        <section className="comparison-files" aria-label="Compared APK files">
          <ComparisonFileCard label="Submitted APK" report={submitted} />
          <div className="comparison-arrow"><GitCompareArrows aria-hidden="true" /></div>
          <ComparisonFileCard label="Trusted reference" report={reference} />
        </section>

        <section className="report-block comparison-differences">
          <div className="report-block-heading">
            <div><p className="section-kicker">Exact comparison</p><h2>{differenceCount ? "What changed" : "No material changes"}</h2></div>
            <span>{differenceCount} {differenceCount === 1 ? "difference" : "differences"}</span>
          </div>
          {differenceCount ? (
            <div className="difference-list">
              <DifferenceSection title="Identity and signing" changes={identityChanges} />
              <DifferenceSection title="Permissions" added={differences.added_permissions} removed={differences.removed_permissions} />
              <DifferenceSection title="Application components" added={differences.added_components} removed={differences.removed_components} />
              <DifferenceSection title="Observed URLs" added={differences.added_urls} removed={differences.removed_urls} />
              <DifferenceSection title="Native libraries" added={differences.added_native_libraries} removed={differences.removed_native_libraries} />
              <DifferenceSection title="Risk assessment" changes={scoreChanges} />
            </div>
          ) : (
            <div className="no-findings"><CheckCircle2 aria-hidden="true" /><div><strong>No compared security attributes changed</strong><p>{differences.identical_file ? "The two files are byte-for-byte identical." : "The hashes differ, but package identity, signing identity, permissions, components, URLs, native libraries, and risk score match."}</p></div></div>
          )}
        </section>
        <p className="report-disclaimer">Similarity is based on the static attributes compared by APKInspector. It does not prove that either APK is safe.</p>
      </div>
    </main>
  );
}

function Stat({ label, value }: { label: string; value: string | number }) {
  return <div className="report-stat"><strong>{value}</strong><span>{label}</span></div>;
}

export function ReportView() {
  const serializedReport = useSyncExternalStore(
    () => () => undefined,
    () => sessionStorage.getItem("apkinspector:last-report"),
    () => null,
  );
  const report = useMemo(() => {
    if (!serializedReport) return null;
    try { return JSON.parse(serializedReport) as AnalysisReport; } catch { return null; }
  }, [serializedReport]);
  const serializedComparison = useSyncExternalStore(
    () => () => undefined,
    () => sessionStorage.getItem("apkinspector:last-comparison"),
    () => null,
  );
  const comparison = useMemo(() => {
    if (!serializedComparison) return null;
    try { return JSON.parse(serializedComparison) as ComparisonReport; } catch { return null; }
  }, [serializedComparison]);

  if (comparison) return <ComparisonView comparison={comparison} />;

  if (!report) {
    return (
      <main className="empty-report">
        <span className="brand-mark"><ScanSearch aria-hidden="true" /></span>
        <p className="section-kicker">No report in this session</p>
        <h1>Analyze an APK to create a report.</h1>
        <p>Reports stay in your browser session and are not retained by the analysis service.</p>
        <Link className="primary-link" href="/">Return to analyzer</Link>
      </main>
    );
  }

  const certificates = report.metadata.signing.certificates;
  return (
    <main className="report-page">
      <header className="report-nav">
        <Link href="/" className="brand"><span className="brand-mark"><ScanSearch aria-hidden="true" /></span><span>APKInspector</span></Link>
        <div className="report-actions">
          <button type="button" onClick={() => downloadJson(report)}><FileJson aria-hidden="true" /> Export JSON</button>
          <button type="button" className="primary-action" onClick={() => window.print()}><Printer aria-hidden="true" /> Print or save PDF</button>
        </div>
      </header>

      <div className="report-container">
        <Link href="/" className="back-link"><ArrowLeft aria-hidden="true" /> New analysis</Link>
        <section className="report-hero">
          <div className="report-title">
            <p className="section-kicker">Static analysis complete</p>
            <h1>{report.metadata.app_name}</h1>
            <code>{report.metadata.package_name}</code>
            <p>Analyzed {new Date(report.received_at).toLocaleString()} · {formatBytes(report.size_bytes)}</p>
          </div>
          <div className={`report-score ${report.risk.rating}`}>
            <div className="score-ring" style={{ "--score": `${report.risk.score * 3.6}deg` } as CSSProperties}>
              <strong>{report.risk.score}</strong><span>/ 100</span>
            </div>
            <div><span>Risk rating</span><strong>{report.risk.rating}</strong></div>
          </div>
        </section>

        <section className="report-stats">
          <Stat label="Findings" value={report.risk.finding_count} />
          <Stat label="Permissions" value={report.metadata.permissions.length} />
          <Stat label="Components" value={componentCount(report)} />
          <Stat label="DEX files" value={report.archive.dex_files} />
          <Stat label="Native libraries" value={report.archive.native_libraries} />
        </section>

        <section className="report-block">
          <div className="report-block-heading"><div><p className="section-kicker">Prioritized evidence</p><h2>Security findings</h2></div><span>{report.findings.length} total</span></div>
          {report.findings.length ? (
            <div className="report-findings">
              {report.findings.map((finding) => {
                const Icon = severityIcon[finding.severity];
                return (
                  <article className="report-finding" key={finding.rule_id}>
                    <div className={`finding-icon ${finding.severity}`}><Icon aria-hidden="true" /></div>
                    <div className="finding-content">
                      <div className="finding-title"><span className={`severity ${finding.severity}`}>{finding.severity}</span><span>{finding.category}</span><code>{finding.rule_id}</code></div>
                      <h3>{finding.title}</h3><p>{finding.description}</p>
                      <div className="finding-columns"><div><strong>Evidence</strong><ul>{finding.evidence.map((item) => <li key={item}>{item}</li>)}</ul></div><div><strong>Recommended action</strong><p>{finding.remediation}</p></div></div>
                    </div>
                    <span className="finding-score">+{finding.score}</span>
                  </article>
                );
              })}
            </div>
          ) : <div className="no-findings"><CheckCircle2 aria-hidden="true" /><div><strong>No scored findings</strong><p>No configured rule produced a risk finding. This does not guarantee the APK is safe.</p></div></div>}
        </section>

        <div className="report-grid">
          <section className="report-block compact-block">
            <div className="report-block-heading"><div><p className="section-kicker">Application</p><h2>Package identity</h2></div></div>
            <dl className="detail-list">
              <div><dt>Version</dt><dd>{report.metadata.version_name ?? "Unknown"} ({report.metadata.version_code ?? "—"})</dd></div>
              <div><dt>SDK range</dt><dd>{report.metadata.sdk.minimum ?? "—"} → {report.metadata.sdk.target ?? "—"}</dd></div>
              <div><dt>Main activity</dt><dd>{report.metadata.main_activity ?? "Not declared"}</dd></div>
              <div><dt>SHA-256</dt><dd className="hash-value">{report.sha256}</dd></div>
            </dl>
          </section>
          <section className="report-block compact-block">
            <div className="report-block-heading"><div><p className="section-kicker">Signing</p><h2>Certificate identity</h2></div><Fingerprint aria-hidden="true" /></div>
            {certificates.length ? certificates.map((certificate) => (
              <dl className="detail-list" key={certificate.sha256}>
                <div><dt>Subject</dt><dd>{certificate.subject ?? "Subject unavailable"}</dd></div>
                <div><dt>SHA-256</dt><dd className="hash-value">{certificate.sha256}</dd></div>
                <div><dt>Schemes</dt><dd>v1 {report.metadata.signing.signed_v1 ? "✓" : "—"} · v2 {report.metadata.signing.signed_v2 ? "✓" : "—"} · v3 {report.metadata.signing.signed_v3 ? "✓" : "—"}</dd></div>
              </dl>
            )) : <p className="muted-copy">No signing certificate was parsed.</p>}
          </section>
        </div>

        <section className="report-block compact-block indicator-block">
          <div className="report-block-heading"><div><p className="section-kicker">Static code signals</p><h2>Endpoints, techniques, and native code</h2></div><Download aria-hidden="true" /></div>
          <div className="indicator-grid">
            <div><strong>Observed URLs</strong>{report.code.urls.length ? <ul>{report.code.urls.map((url) => <li key={url}>{url}</li>)}</ul> : <p>None found</p>}</div>
            <div><strong>Techniques</strong>{report.code.techniques.length ? <ul>{report.code.techniques.map((item) => <li key={item.technique}>{item.technique.replaceAll("_", " ")}</li>)}</ul> : <p>None found</p>}</div>
            <div><strong>Native libraries</strong>{report.code.native_libraries.length ? <ul>{report.code.native_libraries.map((library) => <li key={library.path}>{library.architecture} · {library.path.split("/").at(-1)}</li>)}</ul> : <p>None found</p>}</div>
          </div>
        </section>
        <p className="report-disclaimer">APKInspector performs static analysis and reports indicators, not a guarantee of safety. Review high-impact applications with additional dynamic testing and source-level assessment.</p>
      </div>
    </main>
  );
}
