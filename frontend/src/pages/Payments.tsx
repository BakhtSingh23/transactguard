import { useState } from "react";
import { Link } from "react-router-dom";
import { ApiError } from "../api/client";
import { useCreatePayment, usePayments } from "../api/queries";
import { useAuth } from "../auth/AuthContext";
import { Field, Money, PageHeader, PaymentStatusBadge, StatePanel, when } from "../components/ui";

const TEST_CARDS = [
  { value: "4242424242424242", label: "4242 4242 4242 4242 — approved" },
  { value: "4000000000000002", label: "4000 0000 0000 0002 — declined" },
  { value: "4000000000009995", label: "4000 0000 0000 9995 — insufficient funds" },
];

export function PaymentsPage() {
  const { can } = useAuth();
  const [status, setStatus] = useState("");
  const [minAmount, setMinAmount] = useState("");
  const [maxAmount, setMaxAmount] = useState("");
  const [cursor, setCursor] = useState<string | null>(null);
  const [showCreate, setShowCreate] = useState(false);

  const query = usePayments({
    status: status || undefined,
    min_amount: minAmount ? Number(minAmount) * 100 : undefined,
    max_amount: maxAmount ? Number(maxAmount) * 100 : undefined,
    cursor,
    limit: 25,
  });

  return (
    <>
      <PageHeader
        title="Payments"
        subtitle="Authorise, capture, void and refund simulated card payments."
        actions={
          can("payments:create") ? (
            <button type="button" className="btn btn-primary" onClick={() => setShowCreate(true)}>
              Create test payment
            </button>
          ) : null
        }
      />

      <div className="filters">
        <Field label="Status" htmlFor="status">
          <select
            id="status"
            className="select"
            value={status}
            onChange={(event) => {
              setStatus(event.target.value);
              setCursor(null);
            }}
          >
            <option value="">Any</option>
            {["created", "authorized", "failed", "captured", "voided", "partially_refunded", "refunded"].map((value) => (
              <option key={value} value={value}>
                {value.replace(/_/g, " ")}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Min amount" htmlFor="min">
          <input
            id="min"
            className="input"
            inputMode="decimal"
            placeholder="0.00"
            value={minAmount}
            onChange={(event) => {
              setMinAmount(event.target.value);
              setCursor(null);
            }}
          />
        </Field>
        <Field label="Max amount" htmlFor="max">
          <input
            id="max"
            className="input"
            inputMode="decimal"
            placeholder="10000.00"
            value={maxAmount}
            onChange={(event) => {
              setMaxAmount(event.target.value);
              setCursor(null);
            }}
          />
        </Field>
      </div>

      {query.isLoading ? <StatePanel kind="loading" /> : null}
      {query.isError ? <StatePanel kind="error" body={(query.error as Error).message} /> : null}

      {query.data ? (
        query.data.data.length === 0 ? (
          <StatePanel
            kind="empty"
            title="No payments match"
            body="Adjust the filters, or create a test payment."
          />
        ) : (
          <>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Payment</th>
                    <th>Amount</th>
                    <th>Status</th>
                    <th>Captured</th>
                    <th>Refunded</th>
                    <th>Created</th>
                  </tr>
                </thead>
                <tbody>
                  {query.data.data.map((payment) => (
                    <tr key={payment.id}>
                      <td className="mono">
                        <Link to={`/payments/${payment.id}`}>{payment.id.slice(0, 8)}</Link>
                      </td>
                      <td>
                        <Money amount={payment.amount} currency={payment.currency} />
                      </td>
                      <td>
                        <PaymentStatusBadge status={payment.status} />
                      </td>
                      <td className="muted">
                        <Money amount={payment.captured_amount} currency={payment.currency} />
                      </td>
                      <td className="muted">
                        <Money amount={payment.refunded_amount} currency={payment.currency} />
                      </td>
                      <td className="muted small nowrap">{when(payment.created_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="row mt-16">
              <button
                type="button"
                className="btn btn-sm"
                disabled={!cursor}
                onClick={() => setCursor(null)}
              >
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
              <span className="faint small">Page size 25</span>
            </div>
          </>
        )
      ) : null}

      {showCreate ? <CreatePaymentDialog onClose={() => setShowCreate(false)} /> : null}
    </>
  );
}

function CreatePaymentDialog({ onClose }: { onClose: () => void }) {
  const create = useCreatePayment();
  const [amount, setAmount] = useState("1500.00");
  const [currency, setCurrency] = useState("INR");
  const [card, setCard] = useState(TEST_CARDS[0].value);
  const [holder, setHolder] = useState("Test Customer");
  const [description, setDescription] = useState("");
  const [error, setError] = useState<string | null>(null);

  async function submit() {
    setError(null);
    const minor = Math.round(Number(amount) * 100);
    if (!Number.isFinite(minor) || minor <= 0) {
      setError("Enter an amount greater than zero.");
      return;
    }
    try {
      await create.mutateAsync({
        amount: minor,
        currency,
        card_number: card,
        exp_month: 12,
        exp_year: 2030,
        holder,
        description: description || undefined,
      });
      onClose();
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Could not create the payment.");
    }
  }

  return (
    <div className="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="create-title">
      <div className="modal">
        <h2 id="create-title">Create a test payment</h2>
        <div className="muted small mb-0" style={{ marginBottom: 14 }}>
          Only the three documented test cards are accepted.
        </div>
        <Field label="Test card" htmlFor="card">
          <select id="card" className="select" value={card} onChange={(event) => setCard(event.target.value)}>
            {TEST_CARDS.map((item) => (
              <option key={item.value} value={item.value}>
                {item.label}
              </option>
            ))}
          </select>
        </Field>
        <div className="row" style={{ gap: 12, alignItems: "flex-start" }}>
          <div style={{ flex: 1 }}>
            <Field label="Amount" htmlFor="amount" help="In major units, e.g. 1500.00">
              <input
                id="amount"
                className="input"
                inputMode="decimal"
                value={amount}
                onChange={(event) => setAmount(event.target.value)}
              />
            </Field>
          </div>
          <div style={{ width: 110 }}>
            <Field label="Currency" htmlFor="currency">
              <input
                id="currency"
                className="input"
                maxLength={3}
                value={currency}
                onChange={(event) => setCurrency(event.target.value.toUpperCase())}
              />
            </Field>
          </div>
        </div>
        <Field label="Card holder" htmlFor="holder">
          <input
            id="holder"
            className="input"
            value={holder}
            onChange={(event) => setHolder(event.target.value)}
          />
        </Field>
        <Field label="Description" htmlFor="description" help="Optional. Shown in the payment timeline.">
          <input
            id="description"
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
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => void submit()}
            disabled={create.isPending}
          >
            {create.isPending ? "Creating…" : "Create payment"}
          </button>
        </div>
      </div>
    </div>
  );
}
