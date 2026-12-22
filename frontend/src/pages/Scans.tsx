import { useState } from "react";
import { ApiError, apiDownload } from "../api/client";
import { useCancelScan, useScanTargets, useScans, useStartScan } from "../api/queries";
import { useAuth } from "../auth/AuthContext";
import { PageHeader, StatePanel, duration, when } from "../components/ui";

const STATUS_TONE: Record<string, string> = {
  queued: "warn",
  running: "low",
  completed: "ok",
  failed: "critical",
  cancelled: "neutral",
};

export function ScansPage() {
  const { can } = useAuth();
  const targets = useScanTargets();
  const scans = useScans({});
  const start = useStartScan();
  const cancel = useCancelScan();
  const [error, setError] = useState<string | null>(null);

  const target = targets.data?.[0];
  const rows = scans.data?.data ?? [];
  const active = rows.find((scan) => scan.status === "running" || scan.status === "queued");

  async function begin() {
    if (!target) return;
    setError(null);
    try {
      await start.mutateAsync(target.id);
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Could not start the scan.");
    }
  }

  async function stop(scanId: string) {
    setError(null);
    try {
      await cancel.mutateAsync(scanId);
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Could not cancel the scan.");
    }
  }

  async function download(scanId: string, format: "json" | "html") {
    setError(null);
    try {
      await apiDownload(
        `/api/v1/scans/${scanId}/report?format=${format}`,
        `transactguard-scan-${scanId.slice(0, 8)}.${format}`,
      );
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Could not download the report.");
    }
  }

  return (
    <>
      <PageHeader
        title="Scans"
        subtitle={target ? `Target: ${target.label} (${target.base_url})` : "Loading target…"}
        actions={
          can("scans:create") ? (
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => void begin()}
              disabled={start.isPending || Boolean(active) || !target}
            >
              {start.isPending ? "Starting…" : active ? "Scan in progress" : "Start scan"}
            </button>
          ) : null
        }
      />

      {error ? <div className="state state-error" role="alert" style={{ padding: 12, marginBottom: 14 }}><div className="state-body">{error}</div></div> : null}

      {targets.isError ? <StatePanel kind="error" body={(targets.error as Error).message} /> : null}
      {scans.isLoading ? <StatePanel kind="loading" /> : null}
      {scans.isError ? <StatePanel kind="error" body={(scans.error as Error).message} /> : null}

      {scans.data ? (
        rows.length === 0 ? (
          <StatePanel
            kind="empty"
            title="No scans yet"
            body={can("scans:create") ? "Start a scan to see what the lab target exposes." : "No scan has run against this target."}
          />
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Scan</th>
                  <th>Status</th>
                  <th>Findings</th>
                  <th>Check errors</th>
                  <th>ZAP</th>
                  <th>Duration</th>
                  <th>Started</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {rows.map((scan) => (
                  <tr key={scan.id}>
                    <td className="mono small">{scan.id.slice(0, 8)}</td>
                    <td>
                      <span className={`badge badge-${STATUS_TONE[scan.status] ?? "neutral"}`}>{scan.status}</span>
                    </td>
                    <td>{scan.summary?.findings ?? "-"}</td>
                    <td className={scan.summary?.checks_errored ? "badge badge-critical" : "muted"}>
                      {scan.summary?.checks_errored ?? 0}
                    </td>
                    <td className="muted small">{scan.summary?.zap ?? "-"}</td>
                    <td className="muted small">{duration(scan.started_at, scan.finished_at)}</td>
                    <td className="muted small nowrap">{when(scan.started_at ?? scan.created_at)}</td>
                    <td className="right nowrap">
                      {scan.status === "completed" ? (
                        <>
                          <button type="button" className="btn btn-sm" onClick={() => void download(scan.id, "json")}>
                            JSON
                          </button>{" "}
                          <button type="button" className="btn btn-sm" onClick={() => void download(scan.id, "html")}>
                            HTML
                          </button>{" "}
                        </>
                      ) : null}
                      {can("scans:cancel") && (scan.status === "queued" || scan.status === "running") ? (
                        <button type="button" className="btn btn-sm btn-danger" onClick={() => void stop(scan.id)}>
                          Cancel
                        </button>
                      ) : null}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )
      ) : null}

      {active ? (
        <div className="card mt-16">
          <div className="row">
            <span className="badge badge-low">running</span>
            <span>
              Scan {active.id.slice(0, 8)} is {active.status}. This page refreshes every 3 seconds until it finishes.
            </span>
          </div>
        </div>
      ) : null}
    </>
  );
}
