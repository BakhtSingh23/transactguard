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
  // Each role sees only the widgets it is allowed to read: a merchant owner must
  // never be shown a "0 open findings" for data the API refuses them.
  const canSeePayments = can("payments:read");
  const canSeeFindings = can("findings:read");
  const canSeeScans = can("scans:read");

  const payments = usePayments({ limit: 100, enabled: canSeePayments });
  const findings = useFindings({ limit: 100, enabled: canSeeFindings });
  const scans = useScans({ enabled: canSeeScans });

  const loading =
    (canSeePayments && payments.isLoading) ||
    (canSeeFindings && findings.isLoading) ||
    (canSeeScans && scans.isLoading);

  if (loading) {
    return (
      <>
        <PageHeader title="Overview" subtitle="Payments, findings and the last scan." />
        <StatePanel kind="loading" />
      </>
    );
  }

  const failed = [
    canSeePayments && payments.isError ? payments.error : null,
    canSeeFindings && findings.isError ? findings.error : null,
    canSeeScans && scans.isError ? scans.error : null,
  ].find(Boolean) as Error | undefined;

  if (failed) {
    return (
      <>
        <PageHeader title="Overview" />
        <StatePanel kind="error" body={failed.message} />
      </>
    );
  }

  if (!canSeePayments && !canSeeFindings && !canSeeScans) {
    return (
      <>
        <PageHeader title="Overview" />
        <StatePanel
          kind="empty"
          title="Nothing on the dashboard for your role"
          body="Your role has no payment or security widgets. Use the sections in the sidebar."
        />
      </>
    );
  }

  const rows = payments.data?.data ?? [];
  const totalVolume = rows
    .filter((payment) => ["captured", "partially_refunded", "refunded"].includes(payment.status))
    .reduce((sum, payment) => sum + payment.captured_amount, 0);
  const settled = rows.filter((payment) =>
    ["captured", "partially_refunded", "refunded"].includes(payment.status),
  ).length;
  const failedPayments = rows.filter((payment) => payment.status === "failed").length;
  const attempted = settled + failedPayments;
  const successRate = attempted === 0 ? null : Math.round((settled / attempted) * 100);

  const findingRows = findings.data?.data ?? [];
  const bySeverity = SEVERITIES.map((severity) => ({
    severity,
    count: findingRows.filter(
      (finding) => finding.severity === severity && finding.status !== "verified",
    ).length,
  }));
  const openFindings = bySeverity.reduce((sum, item) => sum + item.count, 0);
  const lastScan = scans.data?.data?.[0];
  const currency = rows[0]?.currency ?? "INR";

  const stats: { label: string; value: React.ReactNode; hint: React.ReactNode }[] = [];
  if (canSeePayments) {
    stats.push({
      label: "Captured volume",
      value: <Money amount={totalVolume} currency={currency} />,
      hint: `Last ${rows.length} payments`,
    });
    stats.push({
      label: "Success rate",
      value: successRate === null ? "-" : `${successRate}%`,
      hint: `${settled} settled · ${failedPayments} failed`,
    });
  }
  if (canSeeFindings) {
    stats.push({
      label: "Open findings",
      value: openFindings,
      hint:
        bySeverity
          .filter((item) => item.count > 0)
          .map((item) => `${item.count} ${item.severity}`)
          .join(" · ") || "none",
    });
  }
  if (canSeeScans) {
    stats.push({
      label: "Last scan",
      value: <span style={{ fontSize: 18 }}>{lastScan ? lastScan.status : "never"}</span>,
      hint: lastScan
        ? `${when(lastScan.finished_at ?? lastScan.created_at)} · ${duration(lastScan.started_at, lastScan.finished_at)}`
        : "No scan has run",
    });
  }

  const subtitleParts = [];
  if (canSeePayments) subtitleParts.push(`${rows.length} recent payments`);
  if (canSeeFindings) subtitleParts.push(`${openFindings} findings not yet verified`);

  return (
    <>
      <PageHeader title="Overview" subtitle={subtitleParts.join(" · ")} />

      <div className={`grid grid-${Math.min(4, Math.max(2, stats.length))}`}>
        {stats.map((stat) => (
          <div className="stat" key={stat.label}>
            <div className="label">{stat.label}</div>
            <div className="value">{stat.value}</div>
            <div className="hint">{stat.hint}</div>
          </div>
        ))}
      </div>

      <div className={`grid ${canSeeFindings && canSeePayments ? "grid-2" : ""} mt-16`}>
        {canSeeFindings ? (
          <div className="card">
            <div className="card-head">
              <h2 style={{ margin: 0 }}>Findings by severity</h2>
              <Link to="/findings" className="small">
                View all
              </Link>
            </div>
            {findingRows.length === 0 ? (
              <StatePanel
                kind="empty"
                title="No findings"
                body="Run a scan to see what the lab target exposes."
              />
            ) : (
              <div style={{ width: "100%", minWidth: 0 }}>
              <ResponsiveContainer width="100%" height={240} debounce={80}>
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
              </div>
            )}
          </div>
        ) : null}

        {canSeePayments ? (
          <div className="card">
            <div className="card-head">
              <h2 style={{ margin: 0 }}>Recent payments</h2>
              <Link to="/payments" className="small">
                Open payments
              </Link>
            </div>
            {rows.length === 0 ? (
              <StatePanel
                kind="empty"
                title="No payments yet"
                body="Create a test payment from the payments screen."
              />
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
                      <td className="muted small nowrap">{when(payment.created_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        ) : null}
      </div>

      {canSeeFindings ? (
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
      ) : null}
    </>
  );
}
