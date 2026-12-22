import { useState } from "react";
import { Link } from "react-router-dom";
import { useFindings } from "../api/queries";
import { FindingStatusBadge, PageHeader, SeverityBadge, StatePanel, when } from "../components/ui";

const SEVERITIES = ["critical", "high", "medium", "low", "informational"];
const STATUSES = ["open", "in_progress", "fixed", "verified", "accepted_risk", "false_positive"];
const OWASP = ["API1:2023", "API2:2023", "API3:2023", "API4:2023", "API5:2023", "API6:2023", "API7:2023", "API8:2023", "API9:2023", "API10:2023"];

export function FindingsPage() {
  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("");
  const [owasp, setOwasp] = useState("");
  const [cursor, setCursor] = useState<string | null>(null);

  const query = useFindings({
    severity: severity || undefined,
    status: status || undefined,
    owasp_category: owasp || undefined,
    cursor,
    limit: 25,
  });

  return (
    <>
      <PageHeader title="Findings" subtitle="Everything the scanner has found, mapped to the OWASP API Top 10." />

      <div className="filters">
        <div className="field">
          <label htmlFor="severity">Severity</label>
          <select
            id="severity"
            className="select"
            value={severity}
            onChange={(event) => {
              setSeverity(event.target.value);
              setCursor(null);
            }}
          >
            <option value="">Any</option>
            {SEVERITIES.map((value) => (
              <option key={value} value={value}>
                {value}
              </option>
            ))}
          </select>
        </div>
        <div className="field">
          <label htmlFor="fstatus">Status</label>
          <select
            id="fstatus"
            className="select"
            value={status}
            onChange={(event) => {
              setStatus(event.target.value);
              setCursor(null);
            }}
          >
            <option value="">Any</option>
            {STATUSES.map((value) => (
              <option key={value} value={value}>
                {value.replace(/_/g, " ")}
              </option>
            ))}
          </select>
        </div>
        <div className="field">
          <label htmlFor="owasp">OWASP category</label>
          <select
            id="owasp"
            className="select"
            value={owasp}
            onChange={(event) => {
              setOwasp(event.target.value);
              setCursor(null);
            }}
          >
            <option value="">Any</option>
            {OWASP.map((value) => (
              <option key={value} value={value}>
                {value}
              </option>
            ))}
          </select>
        </div>
      </div>

      {query.isLoading ? <StatePanel kind="loading" /> : null}
      {query.isError ? <StatePanel kind="error" body={(query.error as Error).message} /> : null}

      {query.data ? (
        query.data.data.length === 0 ? (
          <StatePanel
            kind="empty"
            title="No findings match"
            body="Either the filters exclude everything, or no scan has found anything yet."
          />
        ) : (
          <>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Severity</th>
                    <th>Finding</th>
                    <th>OWASP</th>
                    <th>Endpoint</th>
                    <th>Status</th>
                    <th>Last seen</th>
                  </tr>
                </thead>
                <tbody>
                  {query.data.data.map((finding) => (
                    <tr key={finding.id}>
                      <td>
                        <SeverityBadge severity={finding.severity} />
                      </td>
                      <td>
                        <Link to={`/findings/${finding.id}`}>{finding.title}</Link>
                        <div className="faint small mono">{finding.check_id}</div>
                      </td>
                      <td className="muted small nowrap">{finding.owasp_category}</td>
                      <td className="muted small mono">
                        {finding.method ? `${finding.method} ` : ""}
                        {finding.endpoint ?? "-"}
                      </td>
                      <td>
                        <FindingStatusBadge status={finding.status} />
                      </td>
                      <td className="muted small nowrap">{when(finding.last_seen)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="row mt-16">
              <button type="button" className="btn btn-sm" disabled={!cursor} onClick={() => setCursor(null)}>
                First page
              </button>
              <button
                type="button"
                className="btn btn-sm"
                disabled={!query.data.has_more}
                onClick={() => setCursor(query.data.next_cursor)}
              >
                Next page
              </button>
            </div>
          </>
        )
      ) : null}
    </>
  );
}
