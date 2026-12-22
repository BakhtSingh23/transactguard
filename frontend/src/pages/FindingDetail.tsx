import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { ApiError } from "../api/client";
import { useFinding, useUpdateFinding } from "../api/queries";
import { useAuth } from "../auth/AuthContext";
import { Field, FindingStatusBadge, PageHeader, SeverityBadge, StatePanel, when } from "../components/ui";

const MANUAL_STATUSES = ["open", "in_progress", "fixed", "accepted_risk", "false_positive"];
const REASON_REQUIRED = ["accepted_risk", "false_positive"];

export function FindingDetailPage() {
  const { findingId = "" } = useParams();
  const { can } = useAuth();
  const query = useFinding(findingId);
  const update = useUpdateFinding(findingId);
  const [status, setStatus] = useState("");
  const [note, setNote] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState<string | null>(null);

  if (query.isLoading) {
    return (
      <>
        <PageHeader title="Finding" />
        <StatePanel kind="loading" />
      </>
    );
  }
  if (query.isError) {
    const caught = query.error as ApiError;
    return (
      <>
        <PageHeader title="Finding" />
        <StatePanel
          kind={caught.status === 404 ? "empty" : "error"}
          title={caught.status === 404 ? "Finding not found" : undefined}
          body={caught.status === 404 ? "It may have been removed, or the link is wrong." : caught.message}
        />
      </>
    );
  }

  const finding = query.data!;

  async function apply(nextStatus: string) {
    setError(null);
    if (!nextStatus) {
      setError("Choose a status first.");
      return;
    }
    if (REASON_REQUIRED.includes(nextStatus) && note.trim().length === 0) {
      setError(`${nextStatus.replace(/_/g, " ")} needs a written reason.`);
      return;
    }
    try {
      await update.mutateAsync({ status: nextStatus, note: note.trim() || undefined });
      setStatus("");
      setNote("");
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Could not update the finding.");
    }
  }

  async function copy(text: string) {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(text);
      window.setTimeout(() => setCopied(null), 1500);
    } catch {
      setError("Your browser blocked clipboard access. Select the command and copy it manually.");
    }
  }

  return (
    <>
      <PageHeader
        title={finding.title}
        subtitle={
          <span className="row" style={{ gap: 8 }}>
            <SeverityBadge severity={finding.severity} />
            <FindingStatusBadge status={finding.status} />
            <span className="mono small">{finding.check_id}</span>
            <span className="muted small">{finding.owasp_category}</span>
          </span>
        }
        actions={
          <Link className="btn btn-sm" to="/findings">
            Back to findings
          </Link>
        }
      />

      {error ? <div className="state state-error" role="alert" style={{ padding: 12, marginBottom: 14 }}><div className="state-body">{error}</div></div> : null}

      <div className="grid grid-2">
        <div>
          <div className="card">
            <h2>What this means</h2>
            <p>{finding.description ?? "No description recorded."}</p>
            <h3 className="mt-16">How to fix it</h3>
            <p>{finding.remediation ?? "No remediation recorded."}</p>
            <dl className="kv mt-16">
              <dt>Endpoint</dt>
              <dd className="mono">{finding.method ? `${finding.method} ` : ""}{finding.endpoint ?? "-"}</dd>
              <dt>CVSS vector</dt>
              <dd className="mono small">{finding.cvss_vector}</dd>
              <dt>Fingerprint</dt>
              <dd className="mono small">{finding.fingerprint.slice(0, 16)}…</dd>
              <dt>First seen</dt>
              <dd>{when(finding.first_seen)}</dd>
              <dt>Last seen</dt>
              <dd>{when(finding.last_seen)}</dd>
            </dl>
          </div>

          <div className="card">
            <h2>Evidence</h2>
            {finding.evidence.length === 0 ? (
              <StatePanel kind="empty" title="No evidence" body="This finding has no stored evidence." />
            ) : (
              finding.evidence.map((item, index) => (
                <div key={item.id} style={{ marginBottom: index === finding.evidence.length - 1 ? 0 : 20 }}>
                  <h3>Reproduction</h3>
                  {item.steps && item.steps.length > 0 ? (
                    <ol>
                      {item.steps.map((step) => (
                        <li key={step}>{step}</li>
                      ))}
                    </ol>
                  ) : null}
                  <dl className="kv">
                    <dt>Expected</dt>
                    <dd>{item.expected ?? "-"}</dd>
                    <dt>Actual</dt>
                    <dd>{item.actual ?? "-"}</dd>
                  </dl>
                  {item.request ? (
                    <>
                      <h3 className="mt-16">Request</h3>
                      <pre>{item.request}</pre>
                    </>
                  ) : null}
                  {item.response ? (
                    <>
                      <h3>Response</h3>
                      <pre>{item.response}</pre>
                    </>
                  ) : null}
                  {item.curl ? (
                    <>
                      <div className="row mt-8">
                        <h3 style={{ margin: 0 }}>Reproduce with curl</h3>
                        <button type="button" className="btn btn-sm" onClick={() => void copy(item.curl!)}>
                          {copied === item.curl ? "Copied" : "Copy"}
                        </button>
                      </div>
                      <pre>{item.curl}</pre>
                    </>
                  ) : null}
                </div>
              ))
            )}
          </div>
        </div>

        <div>
          {can("findings:write") ? (
            <div className="card">
              <h2>Change status</h2>
              <Field label="New status" htmlFor="new_status" help="Only a later scan can move a finding to verified.">
                <select id="new_status" className="select" value={status} onChange={(event) => setStatus(event.target.value)}>
                  <option value="">Choose…</option>
                  {MANUAL_STATUSES.filter((value) => value !== finding.status).map((value) => (
                    <option key={value} value={value}>
                      {value.replace(/_/g, " ")}
                    </option>
                  ))}
                </select>
              </Field>
              <Field label="Note" htmlFor="note" help="Required for accepted risk and false positive.">
                <textarea
                  id="note"
                  className="textarea"
                  rows={3}
                  value={note}
                  onChange={(event) => setNote(event.target.value)}
                />
              </Field>
              <button type="button" className="btn btn-primary" disabled={update.isPending} onClick={() => void apply(status)}>
                {update.isPending ? "Saving…" : "Save"}
              </button>
            </div>
          ) : (
            <div className="card">
              <h2>Change status</h2>
              <StatePanel kind="denied" title="Read only" body="Your role can read findings but not change them." />
            </div>
          )}

          <div className="card">
            <h2>History</h2>
            {finding.history.length === 0 ? (
              <StatePanel kind="empty" title="No history yet" body="Status changes will appear here." />
            ) : (
              <ul className="timeline">
                {finding.history.map((row) => (
                  <li key={row.id}>
                    <span className="dot" aria-hidden="true" />
                    <div>
                      <strong>{row.to_status.replace(/_/g, " ")}</strong>
                      {row.from_status ? <span className="muted"> from {row.from_status.replace(/_/g, " ")}</span> : null}
                    </div>
                    {row.note ? <div className="small">{row.note}</div> : null}
                    <div className="faint small">{when(row.created_at)}</div>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      </div>
    </>
  );
}
