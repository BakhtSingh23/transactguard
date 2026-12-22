import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { ApiError } from "../api/client";
import { useDeliveries, usePayment, usePaymentAction } from "../api/queries";
import { useAuth } from "../auth/AuthContext";
import {
  Field,
  Money,
  PageHeader,
  PaymentStatusBadge,
  StatePanel,
  when,
} from "../components/ui";

export function PaymentDetailPage() {
  const { paymentId = "" } = useParams();
  const { can } = useAuth();
  const query = usePayment(paymentId);
  const action = usePaymentAction(paymentId);
  const deliveries = useDeliveries({});
  const [refundAmount, setRefundAmount] = useState("");
  const [refundReason, setRefundReason] = useState("");
  const [error, setError] = useState<string | null>(null);

  if (query.isLoading) {
    return (
      <>
        <PageHeader title="Payment" />
        <StatePanel kind="loading" />
      </>
    );
  }
  if (query.isError) {
    const caught = query.error as ApiError;
    return (
      <>
        <PageHeader title="Payment" />
        <StatePanel
          kind={caught.status === 404 ? "empty" : "error"}
          title={caught.status === 404 ? "Payment not found" : undefined}
          body={caught.status === 404 ? "It may belong to another merchant, or never have existed." : caught.message}
        />
      </>
    );
  }

  const payment = query.data!;
  const refundable = payment.captured_amount - payment.refunded_amount;
  const canCapture = can("payments:capture") && payment.status === "authorized";
  const canVoid = can("payments:void") && payment.status === "authorized";
  const canRefund =
    can("payments:refund") &&
    refundable > 0 &&
    ["captured", "partially_refunded"].includes(payment.status);
  const related = (deliveries.data?.data ?? []).filter((row) => row.payment_id === payment.id);

  async function run(kind: "capture" | "void") {
    setError(null);
    try {
      await action.mutateAsync({ action: kind });
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "The action failed.");
    }
  }

  async function refund() {
    setError(null);
    const minor = refundAmount ? Math.round(Number(refundAmount) * 100) : undefined;
    if (minor !== undefined && (!Number.isFinite(minor) || minor <= 0)) {
      setError("Enter a refund amount greater than zero, or leave it empty for the rest.");
      return;
    }
    try {
      await action.mutateAsync({ action: "refund", amount: minor, reason: refundReason || undefined });
      setRefundAmount("");
      setRefundReason("");
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "The refund failed.");
    }
  }

  return (
    <>
      <PageHeader
        title={`Payment ${payment.id.slice(0, 8)}`}
        subtitle={payment.description ?? "No description"}
        actions={
          <div className="row">
            <Link className="btn btn-sm" to="/payments">
              Back to payments
            </Link>
            {canCapture ? (
              <button type="button" className="btn btn-sm btn-primary" disabled={action.isPending} onClick={() => void run("capture")}>
                Capture
              </button>
            ) : null}
            {canVoid ? (
              <button type="button" className="btn btn-sm btn-danger" disabled={action.isPending} onClick={() => void run("void")}>
                Void
              </button>
            ) : null}
          </div>
        }
      />

      {error ? <div className="state state-error" role="alert" style={{ padding: 12, marginBottom: 14 }}><div className="state-body">{error}</div></div> : null}

      <div className="grid grid-3">
        <div className="card">
          <div className="label muted small">Amount</div>
          <div style={{ fontSize: 24, fontWeight: 600 }}>
            <Money amount={payment.amount} currency={payment.currency} />
          </div>
          <div className="mt-8">
            <PaymentStatusBadge status={payment.status} />
          </div>
        </div>
        <div className="card">
          <div className="label muted small">Captured</div>
          <div style={{ fontSize: 20 }}>
            <Money amount={payment.captured_amount} currency={payment.currency} />
          </div>
          <div className="faint small mt-8">Refunded {((payment.refunded_amount / 100) || 0).toFixed(2)}</div>
        </div>
        <div className="card">
          <div className="label muted small">Payment method</div>
          <div className="mono small">{payment.method_id.slice(0, 8)}…</div>
          <div className="faint small mt-8">Version {payment.version}</div>
        </div>
      </div>

      <div className="grid grid-2 mt-16">
        <div className="card">
          <h2>Timeline</h2>
          <ul className="timeline">
            {payment.events.map((event) => (
              <li key={event.id}>
                <span className="dot" aria-hidden="true" />
                <div>
                  <strong>{event.to_status.replace(/_/g, " ")}</strong>
                  {event.from_status ? <span className="muted"> from {event.from_status.replace(/_/g, " ")}</span> : null}
                </div>
                <div className="faint small">{when(event.created_at)}</div>
              </li>
            ))}
          </ul>
        </div>

        <div className="card">
          <h2>Refunds</h2>
          {payment.refunds.length === 0 ? (
            <StatePanel kind="empty" title="No refunds" body="Nothing has been refunded on this payment." />
          ) : (
            <table>
              <thead>
                <tr>
                  <th>Amount</th>
                  <th>Reason</th>
                  <th>When</th>
                </tr>
              </thead>
              <tbody>
                {payment.refunds.map((refund) => (
                  <tr key={refund.id}>
                    <td>
                      <Money amount={refund.amount} currency={payment.currency} />
                    </td>
                    <td className="muted small">{refund.reason ?? "-"}</td>
                    <td className="muted small">{when(refund.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}

          {canRefund ? (
            <div className="mt-16">
              <h3>Refund this payment</h3>
              <Field label="Amount" htmlFor="refund_amount" help="Leave empty to refund the remaining balance.">
                <input
                  id="refund_amount"
                  className="input"
                  inputMode="decimal"
                  value={refundAmount}
                  onChange={(event) => setRefundAmount(event.target.value)}
                />
              </Field>
              <Field label="Reason" htmlFor="refund_reason">
                <input
                  id="refund_reason"
                  className="input"
                  value={refundReason}
                  onChange={(event) => setRefundReason(event.target.value)}
                />
              </Field>
              <button type="button" className="btn btn-primary" disabled={action.isPending} onClick={() => void refund()}>
                {action.isPending ? "Refunding…" : "Refund"}
              </button>
            </div>
          ) : null}
        </div>
      </div>

      <div className="card mt-16">
        <h2>Webhook deliveries for this payment</h2>
        {related.length === 0 ? (
          <StatePanel
            kind="empty"
            title="No deliveries"
            body="Either no endpoint subscribes to these events, or nothing has fired yet."
          />
        ) : (
          <table>
            <thead>
              <tr>
                <th>Event</th>
                <th>Status</th>
                <th>Attempts</th>
                <th>Response</th>
                <th>Last attempt</th>
              </tr>
            </thead>
            <tbody>
              {related.map((delivery) => (
                <tr key={delivery.id}>
                  <td className="mono small">{delivery.event_type}</td>
                  <td>
                    <span className={`badge badge-${delivery.status === "delivered" ? "ok" : delivery.status === "failed" ? "critical" : "warn"}`}>
                      {delivery.status}
                    </span>
                  </td>
                  <td>{delivery.attempts}</td>
                  <td className="muted small">{delivery.last_response_status ?? "-"}</td>
                  <td className="muted small">{when(delivery.last_attempt_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </>
  );
}
