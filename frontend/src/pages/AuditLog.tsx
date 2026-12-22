import { useState } from "react";
import { useAuditLog, useAuditVerify } from "../api/queries";
import { PageHeader, StatePanel, when } from "../components/ui";

export function AuditLogPage() {
  const [action, setAction] = useState("");
  const [cursor, setCursor] = useState<string | null>(null);
  const log = useAuditLog({ action: action || undefined, cursor });
  const verify = useAuditVerify();

  return (
    <>
      <PageHeader title="Audit log" subtitle="Append-only and hash-chained. Every entry links to the one before it." />

      <div className="card">
        <div className="card-head">
          <h2 style={{ margin: 0 }}>Chain verification</h2>
          <button type="button" className="btn btn-sm" onClick={() => void verify.refetch()}>
            Verify now
          </button>
        </div>
        {verify.isLoading ? <StatePanel kind="loading" /> : null}
        {verify.isError ? <StatePanel kind="error" body={(verify.error as Error).message} /> : null}
        {verify.data ? (
          verify.data.ok ? (
            <div className="row">
              <span className="badge badge-ok">intact</span>
              <span>
                {verify.data.checked} entries verified, head at sequence {verify.data.head_seq}.
              </span>
            </div>
          ) : (
            <div className="state state-error" role="alert">
              <div className="state-title">The chain is broken</div>
              <div className="state-body">
                First bad entry: sequence {verify.data.first_broken_seq} ({verify.data.reason}). Checked{" "}
                {verify.data.checked} entries before it.
              </div>
            </div>
          )
        ) : null}
      </div>

      <div className="filters mt-16">
        <div className="field">
          <label htmlFor="action">Action</label>
          <input
            id="action"
            className="input"
            placeholder="payment.captured"
            value={action}
            onChange={(event) => {
              setAction(event.target.value);
              setCursor(null);
            }}
          />
        </div>
      </div>

      {log.isLoading ? <StatePanel kind="loading" /> : null}
      {log.isError ? <StatePanel kind="error" body={(log.error as Error).message} /> : null}

      {log.data ? (
        log.data.data.length === 0 ? (
          <StatePanel kind="empty" title="No entries" body="Nothing matches this filter." />
        ) : (
          <>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Seq</th>
                    <th>Action</th>
                    <th>Resource</th>
                    <th>Actor</th>
                    <th>IP</th>
                    <th>When</th>
                    <th>Hash</th>
                  </tr>
                </thead>
                <tbody>
                  {log.data.data.map((entry) => (
                    <tr key={entry.id}>
                      <td className="mono">{entry.seq}</td>
                      <td>
                        <details>
                          <summary className="mono small">{entry.action}</summary>
                          <pre>{JSON.stringify(entry.metadata ?? {}, null, 2)}</pre>
                          <div className="faint small mono">
                            prev {entry.prev_hash.slice(0, 12)}… · request {entry.request_id ?? "-"}
                          </div>
                        </details>
                      </td>
                      <td className="small">
                        {entry.resource_type}
                        {entry.resource_id ? ` · ${entry.resource_id.slice(0, 8)}` : ""}
                      </td>
                      <td className="mono small">{entry.actor_id ? entry.actor_id.slice(0, 8) : "-"}</td>
                      <td className="muted small">{entry.ip ?? "-"}</td>
                      <td className="muted small nowrap">{when(entry.created_at)}</td>
                      <td className="mono small">{entry.hash.slice(0, 10)}…</td>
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
                disabled={!log.data.has_more}
                onClick={() => setCursor(log.data.next_cursor)}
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
