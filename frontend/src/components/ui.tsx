import type { ReactNode } from "react";
import type { FindingStatus, PaymentStatus, Severity } from "../api/types";

export function Badge({
  children,
  tone = "neutral",
}: {
  children: ReactNode;
  tone?: Severity | "neutral" | "ok" | "warn";
}) {
  return <span className={`badge badge-${tone}`}>{children}</span>;
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  // Severity is always text plus colour, never colour alone.
  return <span className={`badge badge-${severity}`}>{severity}</span>;
}

const PAYMENT_TONES: Record<PaymentStatus, string> = {
  created: "neutral",
  authorized: "low",
  failed: "critical",
  captured: "ok",
  voided: "neutral",
  partially_refunded: "warn",
  refunded: "informational",
};

export function PaymentStatusBadge({ status }: { status: PaymentStatus }) {
  const tone = PAYMENT_TONES[status] ?? "neutral";
  return <span className={`badge badge-${tone}`}>{status.replace(/_/g, " ")}</span>;
}

const FINDING_TONES: Record<FindingStatus, string> = {
  open: "critical",
  in_progress: "warn",
  fixed: "low",
  verified: "ok",
  accepted_risk: "informational",
  false_positive: "neutral",
};

export function FindingStatusBadge({ status }: { status: FindingStatus }) {
  // A workflow state, so it reads as a white pill with a state dot rather than
  // borrowing a severity colour.
  const tone = FINDING_TONES[status] ?? "neutral";
  return (
    <span className={`badge badge-status status-${status}`} data-tone={tone}>
      {status.replace(/_/g, " ")}
    </span>
  );
}

export function Money({ amount, currency }: { amount: number; currency: string }) {
  const value = amount / 100;
  try {
    return (
      <span className="nowrap">
        {new Intl.NumberFormat(undefined, { style: "currency", currency }).format(value)}
      </span>
    );
  } catch {
    return (
      <span className="nowrap">
        {value.toFixed(2)} {currency}
      </span>
    );
  }
}

export function when(value: string | null | undefined): string {
  if (!value) return "-";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "-";
  return date.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function duration(from: string | null, to: string | null): string {
  if (!from || !to) return "-";
  const seconds = Math.max(0, (new Date(to).getTime() - new Date(from).getTime()) / 1000);
  if (seconds < 60) return `${seconds.toFixed(1)}s`;
  return `${Math.floor(seconds / 60)}m ${Math.round(seconds % 60)}s`;
}

export function StatePanel({
  kind,
  title,
  body,
  action,
}: {
  kind: "loading" | "empty" | "error" | "denied";
  title?: string;
  body?: string;
  action?: ReactNode;
}) {
  if (kind === "loading") {
    return (
      <div className="card" role="status" aria-busy="true" aria-live="polite">
        <div className="skeleton" style={{ width: "38%", marginBottom: 10 }} />
        <div className="skeleton" style={{ width: "72%", marginBottom: 10 }} />
        <div className="skeleton" style={{ width: "55%" }} />
        <span className="faint small" style={{ display: "block", marginTop: 12 }}>
          Loading…
        </span>
      </div>
    );
  }
  const defaults = {
    empty: { title: "Nothing here yet", body: "There is nothing to show for this view." },
    error: { title: "That did not work", body: "The request failed. Try again." },
    denied: {
      title: "You do not have access",
      body: "Your role does not include this permission. Ask an administrator if you need it.",
    },
  }[kind];
  return (
    <div className={`state state-${kind}`} role={kind === "error" ? "alert" : "status"}>
      <div className="state-title">{title ?? defaults.title}</div>
      <div className="state-body">{body ?? defaults.body}</div>
      {action}
    </div>
  );
}

export function PageHeader({
  title,
  subtitle,
  actions,
}: {
  title: string;
  subtitle?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <div className="row" style={{ marginBottom: 18 }}>
      <div>
        <h1>{title}</h1>
        {subtitle ? <div className="muted small mt-0">{subtitle}</div> : null}
      </div>
      <div className="spacer" />
      {actions}
    </div>
  );
}

export function Field({
  label,
  htmlFor,
  help,
  error,
  children,
}: {
  label: string;
  htmlFor: string;
  help?: string;
  error?: string;
  children: ReactNode;
}) {
  return (
    <div className="field">
      <label htmlFor={htmlFor}>{label}</label>
      {children}
      {help && !error ? <span className="help">{help}</span> : null}
      {error ? (
        <span className="error" role="alert">
          {error}
        </span>
      ) : null}
    </div>
  );
}
