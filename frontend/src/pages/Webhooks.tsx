import { useState } from "react";
import { ApiError } from "../api/client";
import {
  useCreateEndpoint,
  useDeleteEndpoint,
  useDeliveries,
  useEndpoints,
  useRetryDelivery,
} from "../api/queries";
import { useAuth } from "../auth/AuthContext";
import { Field, PageHeader, StatePanel, when } from "../components/ui";

const EVENT_TYPES = [
  "payment.authorized",
  "payment.failed",
  "payment.captured",
  "payment.voided",
  "payment.refunded",
];

export function WebhooksPage() {
  const { can } = useAuth();
  const endpoints = useEndpoints();
  const deliveries = useDeliveries({});
  const remove = useDeleteEndpoint();
  const retry = useRetryDelivery();
  const [showAdd, setShowAdd] = useState(false);
  const [newSecret, setNewSecret] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const manage = can("webhooks:manage");

  async function destroy(endpointId: string) {
    setError(null);
    try {
      await remove.mutateAsync(endpointId);
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Could not remove the endpoint.");
    }
  }

  async function resend(deliveryId: string) {
    setError(null);
    try {
      await retry.mutateAsync(deliveryId);
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Could not retry the delivery.");
    }
  }

  return (
    <>
      <PageHeader
        title="Webhooks"
        subtitle="Signed events, delivered by the worker with retries."
        actions={
          manage ? (
            <button type="button" className="btn btn-primary" onClick={() => setShowAdd(true)}>
              Add endpoint
            </button>
          ) : null
        }
      />

      {error ? <div className="state state-error" role="alert" style={{ padding: 12, marginBottom: 14 }}><div className="state-body">{error}</div></div> : null}

      <div className="card">
        <h2>Endpoints</h2>
        {endpoints.isLoading ? <StatePanel kind="loading" /> : null}
        {endpoints.isError ? <StatePanel kind="error" body={(endpoints.error as Error).message} /> : null}
        {endpoints.data ? (
          endpoints.data.length === 0 ? (
            <StatePanel
              kind="empty"
              title="No endpoints"
              body={manage ? "Add an endpoint to start receiving signed events." : "No endpoint has been registered."}
            />
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>URL</th>
                    <th>Events</th>
                    <th>State</th>
                    <th>Created</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {endpoints.data.map((endpoint) => (
                    <tr key={endpoint.id}>
                      <td className="mono small">{endpoint.url}</td>
                      <td className="small">{endpoint.events.join(", ")}</td>
                      <td>
                        <span className={`badge badge-${endpoint.active ? "ok" : "neutral"}`}>
                          {endpoint.active ? "active" : "disabled"}
                        </span>
                      </td>
                      <td className="muted small nowrap">{when(endpoint.created_at)}</td>
                      <td className="right">
                        {manage && endpoint.active ? (
                          <button type="button" className="btn btn-sm btn-danger" onClick={() => void destroy(endpoint.id)}>
                            Remove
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
      </div>

      <div className="card mt-16">
        <h2>Delivery log</h2>
        {deliveries.isLoading ? <StatePanel kind="loading" /> : null}
        {deliveries.data ? (
          deliveries.data.data.length === 0 ? (
            <StatePanel kind="empty" title="No deliveries" body="Capture a payment with an endpoint subscribed to it." />
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Event</th>
                    <th>Status</th>
                    <th>Attempts</th>
                    <th>Response</th>
                    <th>Next attempt</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {deliveries.data.data.map((delivery) => (
                    <tr key={delivery.id}>
                      <td className="mono small">{delivery.event_type}</td>
                      <td>
                        <span
                          className={`badge badge-${delivery.status === "delivered" ? "ok" : delivery.status === "failed" ? "critical" : "warn"}`}
                        >
                          {delivery.status}
                        </span>
                      </td>
                      <td>{delivery.attempts}</td>
                      <td className="muted small">
                        {delivery.last_response_status ?? "-"}
                        {delivery.last_response_body ? ` · ${delivery.last_response_body.slice(0, 40)}` : ""}
                      </td>
                      <td className="muted small nowrap">{when(delivery.next_attempt_at)}</td>
                      <td className="right">
                        {manage && delivery.status !== "delivered" ? (
                          <button type="button" className="btn btn-sm" onClick={() => void resend(delivery.id)}>
                            Retry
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
      </div>

      {showAdd ? (
        <AddEndpointDialog
          onClose={() => setShowAdd(false)}
          onCreated={(secret) => {
            setShowAdd(false);
            setNewSecret(secret);
          }}
        />
      ) : null}

      {newSecret ? (
        <div className="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="secret-title">
          <div className="modal">
            <h2 id="secret-title">Signing secret</h2>
            <div className="muted small" style={{ marginBottom: 12 }}>
              This is shown once. Store it now; it cannot be retrieved later.
            </div>
            <pre>{newSecret}</pre>
            <div className="row">
              <div className="spacer" />
              <button type="button" className="btn btn-primary" onClick={() => setNewSecret(null)}>
                I have stored it
              </button>
            </div>
          </div>
        </div>
      ) : null}
    </>
  );
}

function AddEndpointDialog({
  onClose,
  onCreated,
}: {
  onClose: () => void;
  onCreated: (secret: string) => void;
}) {
  const create = useCreateEndpoint();
  const [url, setUrl] = useState("http://merchant_mock:9000/webhooks/demo");
  const [events, setEvents] = useState<string[]>(["payment.captured"]);
  const [description, setDescription] = useState("");
  const [error, setError] = useState<string | null>(null);

  function toggle(event: string) {
    setEvents((current) =>
      current.includes(event) ? current.filter((item) => item !== event) : [...current, event],
    );
  }

  async function submit() {
    setError(null);
    if (events.length === 0) {
      setError("Choose at least one event.");
      return;
    }
    try {
      const created = await create.mutateAsync({ url, events, description: description || undefined });
      onCreated(created.secret ?? "");
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Could not add the endpoint.");
    }
  }

  return (
    <div className="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="add-endpoint">
      <div className="modal">
        <h2 id="add-endpoint">Add a webhook endpoint</h2>
        <Field
          label="URL"
          htmlFor="endpoint_url"
          help="Only hosts on the allowlist are accepted. merchant_mock is the lab receiver."
        >
          <input id="endpoint_url" className="input" value={url} onChange={(event) => setUrl(event.target.value)} />
        </Field>
        <div className="field">
          <span className="small" style={{ fontWeight: 500, color: "var(--muted)" }}>
            Events
          </span>
          {EVENT_TYPES.map((event) => (
            <label key={event} className="row small" style={{ gap: 8, fontWeight: 400 }}>
              <input type="checkbox" checked={events.includes(event)} onChange={() => toggle(event)} />
              <span className="mono">{event}</span>
            </label>
          ))}
        </div>
        <Field label="Description" htmlFor="endpoint_description">
          <input
            id="endpoint_description"
            className="input"
            value={description}
            onChange={(event) => setDescription(event.target.value)}
          />
        </Field>
        {error ? (
          <div className="state state-error" role="alert" style={{ padding: 10, marginBottom: 12 }}>
            <div className="state-body">{error}</div>
          </div>
        ) : null}
        <div className="row">
          <div className="spacer" />
          <button type="button" className="btn" onClick={onClose} disabled={create.isPending}>
            Cancel
          </button>
          <button type="button" className="btn btn-primary" onClick={() => void submit()} disabled={create.isPending}>
            {create.isPending ? "Adding…" : "Add endpoint"}
          </button>
        </div>
      </div>
    </div>
  );
}
