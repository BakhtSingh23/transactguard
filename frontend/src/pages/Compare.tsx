import { useState } from "react";
import { Link } from "react-router-dom";
import { useScanFindings, useScans } from "../api/queries";
import type { Finding } from "../api/types";
import { PageHeader, SeverityBadge, StatePanel, when } from "../components/ui";

export function ComparePage() {
  const scans = useScans({});
  const [left, setLeft] = useState("");
  const [right, setRight] = useState("");
  const leftFindings = useScanFindings(left || null);
  const rightFindings = useScanFindings(right || null);

  const completed = (scans.data?.data ?? []).filter((scan) => scan.status === "completed");

  function diff() {
    const before = new Map<string, Finding>((leftFindings.data ?? []).map((item) => [item.fingerprint, item]));
    const after = new Map<string, Finding>((rightFindings.data ?? []).map((item) => [item.fingerprint, item]));
    const added = [...after.values()].filter((item) => !before.has(item.fingerprint));
    const fixed = [...before.values()].filter((item) => !after.has(item.fingerprint));
    const still = [...after.values()].filter((item) => before.has(item.fingerprint));
    return { added, fixed, still };
  }

  const ready = left && right && leftFindings.data && rightFindings.data;
  const result = ready ? diff() : null;

  return (
    <>
      <PageHeader title="Scan comparison" subtitle="What is new, what is fixed, and what is still open between two scans." />

      <div className="card">
        <div className="grid grid-2">
          <div className="field">
            <label htmlFor="left">Earlier scan</label>
            <select id="left" className="select" value={left} onChange={(event) => setLeft(event.target.value)}>
              <option value="">Choose a scan…</option>
              {completed.map((scan) => (
                <option key={scan.id} value={scan.id}>
                  {when(scan.finished_at ?? scan.created_at)} · {scan.summary?.findings ?? 0} findings
                </option>
              ))}
            </select>
          </div>
          <div className="field">
            <label htmlFor="right">Later scan</label>
            <select id="right" className="select" value={right} onChange={(event) => setRight(event.target.value)}>
              <option value="">Choose a scan…</option>
              {completed.map((scan) => (
                <option key={scan.id} value={scan.id}>
                  {when(scan.finished_at ?? scan.created_at)} · {scan.summary?.findings ?? 0} findings
                </option>
              ))}
            </select>
          </div>
        </div>
        {completed.length < 2 ? (
          <div className="muted small">Two completed scans are needed. Run a scan from the Scans screen.</div>
        ) : null}
      </div>

      {leftFindings.isLoading || rightFindings.isLoading ? <StatePanel kind="loading" /> : null}

      {result ? (
        <>
          <div className="grid grid-3 mt-16">
            <div className="stat">
              <div className="label">New</div>
              <div className="value" style={{ color: "var(--critical)" }}>{result.added.length}</div>
              <div className="hint">Detected only in the later scan</div>
            </div>
            <div className="stat">
              <div className="label">Fixed</div>
              <div className="value" style={{ color: "var(--ok)" }}>{result.fixed.length}</div>
              <div className="hint">Detected only in the earlier scan</div>
            </div>
            <div className="stat">
              <div className="label">Still open</div>
              <div className="value">{result.still.length}</div>
              <div className="hint">In both scans</div>
            </div>
          </div>

          {[
            { key: "added", title: "New in the later scan", rows: result.added },
            { key: "fixed", title: "No longer detected", rows: result.fixed },
            { key: "still", title: "Still present", rows: result.still },
          ].map((group) => (
            <div className="card mt-16" key={group.key}>
              <h2>{group.title}</h2>
              {group.rows.length === 0 ? (
                <StatePanel kind="empty" title="Nothing in this group" body="This bucket is empty for the two scans you chose." />
              ) : (
                <table>
                  <thead>
                    <tr>
                      <th>Severity</th>
                      <th>Finding</th>
                      <th>Check</th>
                      <th>Endpoint</th>
                    </tr>
                  </thead>
                  <tbody>
                    {group.rows.map((finding) => (
                      <tr key={finding.fingerprint}>
                        <td>
                          <SeverityBadge severity={finding.severity} />
                        </td>
                        <td>
                          <Link to={`/findings/${finding.id}`}>{finding.title}</Link>
                        </td>
                        <td className="mono small">{finding.check_id}</td>
                        <td className="muted small mono">{finding.endpoint ?? "-"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          ))}
        </>
      ) : null}
    </>
  );
}
