export type Role = "admin" | "analyst" | "auditor" | "merchant_owner" | "merchant_staff";

export interface User {
  id: string;
  email: string;
  role: Role;
  merchant_id: string | null;
  is_active: boolean;
  created_at: string;
  last_login_at?: string | null;
}

export interface MeResponse {
  user: User;
  permissions: string[];
}

export interface SessionResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
  user: User;
}

export interface Payment {
  id: string;
  merchant_id: string;
  method_id: string;
  amount: number;
  currency: string;
  status: PaymentStatus;
  captured_amount: number;
  refunded_amount: number;
  version: number;
  description: string | null;
  failure_code: string | null;
  created_at: string;
  captured_at?: string | null;
  voided_at?: string | null;
}

export type PaymentStatus =
  | "created"
  | "authorized"
  | "failed"
  | "captured"
  | "voided"
  | "partially_refunded"
  | "refunded";

export interface PaymentEvent {
  id: string;
  from_status: string | null;
  to_status: string;
  actor_id: string | null;
  created_at: string;
  metadata?: Record<string, unknown> | null;
}

export interface Refund {
  id: string;
  payment_id: string;
  amount: number;
  reason: string | null;
  status: string;
  created_at: string;
}

export interface PaymentDetail extends Payment {
  events: PaymentEvent[];
  refunds: Refund[];
}

export interface PaymentMethod {
  id: string;
  token: string;
  brand: string;
  last4: string;
  exp_month: number;
  exp_year: number;
  created_at: string;
}

export interface ListResponse<T> {
  data: T[];
  next_cursor: string | null;
  has_more: boolean;
}

export interface WebhookEndpoint {
  id: string;
  url: string;
  events: string[];
  active: boolean;
  description: string | null;
  created_at: string;
  secret?: string;
}

export interface WebhookDelivery {
  id: string;
  endpoint_id: string;
  event_id: string;
  event_type: string;
  payment_id: string | null;
  attempts: number;
  status: "pending" | "delivering" | "delivered" | "failed";
  next_attempt_at: string;
  last_response_status: number | null;
  last_response_body: string | null;
  last_attempt_at: string | null;
  delivered_at: string | null;
  created_at: string;
}

export interface ScanTarget {
  id: string;
  label: string;
  description: string;
  base_url: string;
}

export type Severity = "critical" | "high" | "medium" | "low" | "informational";
export type FindingStatus =
  | "open"
  | "in_progress"
  | "fixed"
  | "verified"
  | "accepted_risk"
  | "false_positive";

export interface Scan {
  id: string;
  target_id: string;
  profile: string;
  status: "queued" | "running" | "completed" | "failed" | "cancelled";
  started_at: string | null;
  finished_at: string | null;
  requested_by: string | null;
  summary: {
    checks_run?: number;
    checks_errored?: number;
    findings?: number;
    by_severity?: Record<string, number>;
    errors?: { check_id: string; message: string }[];
    requests?: number;
    duration_seconds?: number;
    zap?: string;
    new?: number;
    reopened?: number;
    still_open?: number;
    verified?: number;
  } | null;
  error: string | null;
  created_at: string;
}

export interface Evidence {
  id: string;
  scan_id: string;
  request: string | null;
  response: string | null;
  steps: string[] | null;
  expected: string | null;
  actual: string | null;
  curl: string | null;
}

export interface FindingHistory {
  id: string;
  from_status: string | null;
  to_status: string;
  actor_id: string | null;
  note: string | null;
  created_at: string;
}

export interface Finding {
  id: string;
  fingerprint: string;
  target_id: string;
  check_id: string;
  title: string;
  severity: Severity;
  cvss_vector: string;
  owasp_category: string;
  endpoint: string | null;
  method: string | null;
  status: FindingStatus;
  assignee_id: string | null;
  first_seen: string;
  last_seen: string;
}

export interface FindingDetail extends Finding {
  description: string | null;
  remediation: string | null;
  evidence: Evidence[];
  history: FindingHistory[];
}

export interface AuditEntry {
  id: string;
  seq: number;
  actor_id: string | null;
  action: string;
  resource_type: string;
  resource_id: string | null;
  ip: string | null;
  request_id: string | null;
  metadata: Record<string, unknown> | null;
  prev_hash: string;
  hash: string;
  created_at: string;
}

export interface AuditVerify {
  ok: boolean;
  checked: number;
  head_seq: number;
  first_broken_seq: number | null;
  first_broken_id: string | null;
  reason: string | null;
}
