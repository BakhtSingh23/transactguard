import { Link } from "react-router-dom";
import { Bar, BarChart, CartesianGrid, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { useAuth } from "../auth/AuthContext";
import { useFindings, usePayments, useScans } from "../api/queries";
import { Money, PageHeader, SeverityBadge, StatePanel, duration, when } from "../components/ui";
import type { Severity } from "../api/types";

const SEVERITY_COLOURS: Record<string, string> = {
  critical: "#b42318",
  high: "#d92d20",
  medium: "#b54708",
  low: "#175cd3",
  informational: "#475467",
};

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "informational"];

export function OverviewPage() {
  const { can } = useAuth();
  const payments = usePayments({ limit: 100 });
  const findings = useFindings({ limit: 100 });
  const scans = useScans({});

  if (payments.isLoading || findings.isLoading || scans.isLoading) {
    return (
      <>
        <PageHeader title="Overview" subtitle="Payments, findings and the last scan." />
        <StatePanel kind="loading" />
      </>
    );
  }

  if (payments.isError) {
    return (
      <>
        <PageHeader title="Overview" />
        <StatePanel kind="error" body={(payments.error as Error).message} />
      </>
    );
  }

  const rows = payments.data?.data ?? [];
  const totalVolume = rows
    .filter((payment) => payment.status === "captured" || payment.status === "partially_refunded" || payment.status === "refunded")
    .reduce((sum, payment) => sum + payment.captured_amount, 0);
  const settled = rows.filter((payment) => ["captured", "partially_refunded", "refunded"].includes(payment.status)).length;
  const failed = rows.filter((payment) => payment.status === "failed").length;
  const attempted = settled + failed;
  const successRate = attempted === 0 ? null : Math.round((settled / attempted) * 100);

  const findingRows = findings.data?.data ?? [];
  const bySeverity = SEVERITIES.map((severity) => ({
    severity,
    count: findingRows.filter((finding) => finding.severity === severity && finding.status !== "verified").length,
  }));
  const openFindings = bySeverity.reduce((sum, item) => sum + item.count, 0);
  const lastScan = scans.data?.data?.[0];
  const currency = rows[0]?.currency ?? "INR";

  return (
    <>
      <PageHeader
        title="Overview"
        subtitle={`${rows.length} recent payments · ${openFindings} findings not yet verified`}
      />

      <div className="grid grid-4">
        <div className="stat">
          <div className="label">Captured volume</div>
          <div className="value">
            <Money amount={totalVolume} currency={currency} />
          </div>
          <div className="hint">Last {rows.length} payments</div>
        </div>
        <div className="stat">
          <div className="label">Success rate</div>
          <div className="value">{successRate === null ? "-" : `${successRate}%`}</div>
          <div className="hint">
            {settled} settled · {failed} failed
          </div>
        </div>
        <div className="stat">
          <div className="label">Open findings</div>
          <div className="value">{openFindings}</div>
          <div className="hint">
            {bySeverity
              .filter((item) => item.count > 0)
              .map((item) => `${item.count} ${item.severity}`)
              .join(" · ") || "none"}
          </div>
        </div>
        <div className="stat">
          <div className="label">Last scan</div>
          <div className="value" style={{ fontSize: 18 }}>
            {lastScan ? lastScan.status : "never"}
          </div>
          <div className="hint">
            {lastScan ? `${when(lastScan.finished_at ?? lastScan.created_at)} · ${duration(lastScan.started_at, lastScan.finished_at)}` : "No scan has run"}
          </div>
        </div>
      </div>

      <div className="grid grid-2 mt-16">
        <div className="card">
          <div className="card-head">
            <h2 style={{ margin: 0 }}>Findings by severity</h2>
            <Link to="/findings" className="small">
              View all
            </Link>
          </div>
          {findingRows.length === 0 ? (
            <StatePanel kind="empty" title="No findings" body="Run a scan to see what the lab target exposes." />
          ) : (
            <ResponsiveContainer width="100%" height={240}>
              <BarChart data={bySeverity} margin={{ top: 4, right: 8, left: -18, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#eceef2" vertical={false} />
                <XAxis dataKey="severity" tick={{ fontSize: 11 }} stroke="#98a2b3" />
                <YAxis allowDecimals={false} tick={{ fontSize: 11 }} stroke="#98a2b3" />
                <Tooltip contentStyle={{ fontSize: 12, borderRadius: 8 }} />
                <Bar dataKey="count" radius={[4, 4, 0, 0]}>
                  {bySeverity.map((entry) => (
                    <Cell key={entry.severity} fill={SEVERITY_COLOURS[entry.severity]} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          )}
        </div>

        <div className="card">
          <div className="card-head">
            <h2 style={{ margin: 0 }}>Recent payments</h2>
            <Link to="/payments" className="small">
              Open payments
            </Link>
          </div>
          {rows.length === 0 ? (
            <StatePanel kind="empty" title="No payments yet" body="Create a test payment from the payments screen." />
          ) : (
            <table>
              <thead>
                <tr>
                  <th>Amount</th>
                  <th>Status</th>
                  <th>Created</th>
                </tr>
              </thead>
              <tbody>
                {rows.slice(0, 6).map((payment) => (
                  <tr key={payment.id}>
                    <td>
                      <Link to={`/payments/${payment.id}`}>
                        <Money amount={payment.amount} currency={payment.currency} />
                      </Link>
                    </td>
                    <td>{payment.status.replace(/_/g, " ")}</td>
                    <td className="muted small">{when(payment.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>

      <div className="card mt-16">
        <div className="card-head">
          <h2 style={{ margin: 0 }}>Open findings</h2>
          {can("scans:create") ? (
            <Link to="/scans" className="btn btn-sm">
              Run a scan
            </Link>
          ) : null}
        </div>
        {findingRows.length === 0 ? (
          <StatePanel
            kind="empty"
            title="Nothing open"
            body="Either no scan has run, or the last one was clean."
          />
        ) : (
          <table>
            <thead>
              <tr>
                <th>Severity</th>
                <th>Finding</th>
                <th>OWASP</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {findingRows
                .filter((finding) => finding.status !== "verified")
                .slice(0, 8)
                .map((finding) => (
                  <tr key={finding.id}>
                    <td>
                      <SeverityBadge severity={finding.severity} />
                    </td>
                    <td>
                      <Link to={`/findings/${finding.id}`}>{finding.title}</Link>
                    </td>
                    <td className="muted small">{finding.owasp_category}</td>
                    <td className="small">{finding.status.replace(/_/g, " ")}</td>
                  </tr>
                ))}
            </tbody>
          </table>
        )}
      </div>
    </>
  );
}
