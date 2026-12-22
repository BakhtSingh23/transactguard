import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiFetch, queryString } from "./client";
import type {
  AuditEntry,
  AuditVerify,
  Finding,
  FindingDetail,
  ListResponse,
  MeResponse,
  PaymentDetail,
  Payment,
  PaymentMethod,
  Scan,
  ScanTarget,
  User,
  WebhookDelivery,
  WebhookEndpoint,
} from "./types";

export function usePayments(params: {
  status?: string;
  cursor?: string | null;
  limit?: number;
  min_amount?: number;
  max_amount?: number;
  created_from?: string;
  created_to?: string;
  enabled?: boolean;
}) {
  const { enabled = true, ...filters } = params;
  return useQuery({
    queryKey: ["payments", filters],
    queryFn: () =>
      apiFetch<ListResponse<Payment>>(`/api/v1/payments${queryString({ ...filters, cursor: filters.cursor ?? undefined })}`),
    enabled,
  });
}

export function usePayment(paymentId: string) {
  return useQuery({
    queryKey: ["payment", paymentId],
    queryFn: () => apiFetch<PaymentDetail>(`/api/v1/payments/${paymentId}`),
  });
}

export function useCreatePayment() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: async (input: {
      amount: number;
      currency: string;
      card_number: string;
      exp_month: number;
      exp_year: number;
      holder: string;
      description?: string;
    }) => {
      const method = await apiFetch<PaymentMethod>("/api/v1/payment-methods", {
        method: "POST",
        body: {
          card_number: input.card_number,
          exp_month: input.exp_month,
          exp_year: input.exp_year,
          holder: input.holder,
        },
      });
      return apiFetch<Payment>(`/api/v1/payments`, {
        method: "POST",
        headers: { "Idempotency-Key": crypto.randomUUID() },
        body: {
          amount: input.amount,
          currency: input.currency,
          payment_method_id: method.id,
          description: input.description,
        },
      });
    },
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["payments"] });
    },
  });
}

export function usePaymentAction(paymentId: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: async (input: { action: "capture" | "void" | "refund"; amount?: number; reason?: string }) => {
      const path =
        input.action === "refund"
          ? `/api/v1/payments/${paymentId}/refunds`
          : `/api/v1/payments/${paymentId}/${input.action}`;
      const body =
        input.action === "refund" ? { amount: input.amount, reason: input.reason } : undefined;
      return apiFetch<Payment>(path, {
        method: "POST",
        headers: { "Idempotency-Key": crypto.randomUUID() },
        body,
      });
    },
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["payment", paymentId] });
      void client.invalidateQueries({ queryKey: ["payments"] });
    },
  });
}

export function useEndpoints() {
  return useQuery({
    queryKey: ["webhook-endpoints"],
    queryFn: () => apiFetch<WebhookEndpoint[]>("/api/v1/webhook-endpoints"),
  });
}

export function useDeliveries(params: { status?: string; endpoint_id?: string } = {}) {
  return useQuery({
    queryKey: ["webhook-deliveries", params],
    queryFn: () =>
      apiFetch<ListResponse<WebhookDelivery>>(`/api/v1/webhook-deliveries${queryString(params)}`),
    refetchInterval: 10_000,
  });
}

export function useScans(params: { status?: string; cursor?: string | null; enabled?: boolean } = {}) {
  const { enabled = true, ...filters } = params;
  return useQuery({
    queryKey: ["scans", filters],
    queryFn: () =>
      apiFetch<ListResponse<Scan>>(
        `/api/v1/scans${queryString({ status: filters.status, cursor: filters.cursor ?? undefined })}`,
      ),
    enabled,
    // Poll while a scan is running; stop as soon as nothing is queued or running.
    refetchInterval: (query) => {
      const data = query.state.data as ListResponse<Scan> | undefined;
      const active = data?.data.some((scan) => scan.status === "running" || scan.status === "queued");
      return active ? 3000 : false;
    },
  });
}

export function useScanTargets() {
  return useQuery({
    queryKey: ["scan-targets"],
    queryFn: () => apiFetch<ScanTarget[]>("/api/v1/scan-targets"),
  });
}

export function useStartScan() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (targetId: string) =>
      apiFetch<Scan>("/api/v1/scans", { method: "POST", body: { target_id: targetId } }),
    onSuccess: () => void client.invalidateQueries({ queryKey: ["scans"] }),
  });
}

export function useCancelScan() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (scanId: string) =>
      apiFetch<Scan>(`/api/v1/scans/${scanId}/cancel`, { method: "POST" }),
    onSuccess: () => void client.invalidateQueries({ queryKey: ["scans"] }),
  });
}

export function useFindings(params: {
  severity?: string;
  status?: string;
  owasp_category?: string;
  cursor?: string | null;
  limit?: number;
  enabled?: boolean;
} = {}) {
  const { enabled = true, ...filters } = params;
  return useQuery({
    queryKey: ["findings", filters],
    queryFn: () =>
      apiFetch<ListResponse<Finding>>(
        `/api/v1/findings${queryString({ ...filters, cursor: filters.cursor ?? undefined })}`,
      ),
    enabled,
  });
}

export function useFinding(findingId: string) {
  return useQuery({
    queryKey: ["finding", findingId],
    queryFn: () => apiFetch<FindingDetail>(`/api/v1/findings/${findingId}`),
  });
}

export function useUpdateFinding(findingId: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (input: { status?: string; note?: string; assignee_id?: string }) =>
      apiFetch<FindingDetail>(`/api/v1/findings/${findingId}`, { method: "PATCH", body: input }),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["finding", findingId] });
      void client.invalidateQueries({ queryKey: ["findings"] });
    },
  });
}

export function useAuditLog(params: { action?: string; cursor?: string | null } = {}) {
  return useQuery({
    queryKey: ["audit-logs", params],
    queryFn: () =>
      apiFetch<ListResponse<AuditEntry>>(
        `/api/v1/audit-logs${queryString({ action: params.action, cursor: params.cursor ?? undefined })}`,
      ),
  });
}

export function useAuditVerify() {
  return useQuery({
    queryKey: ["audit-verify"],
    queryFn: () => apiFetch<AuditVerify>("/api/v1/audit-logs/verify"),
  });
}

export function useUsers() {
  return useQuery({
    queryKey: ["users"],
    queryFn: () => apiFetch<ListResponse<User>>("/api/v1/users?limit=100"),
  });
}

export function useCreateUser() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (input: { email: string; password: string; role: string }) =>
      apiFetch<User>("/api/v1/users", { method: "POST", body: input }),
    onSuccess: () => void client.invalidateQueries({ queryKey: ["users"] }),
  });
}

export function useUpdateUser() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (input: { id: string; role?: string; is_active?: boolean }) =>
      apiFetch<User>(`/api/v1/users/${input.id}`, {
        method: "PATCH",
        body: { role: input.role, is_active: input.is_active },
      }),
    onSuccess: () => void client.invalidateQueries({ queryKey: ["users"] }),
  });
}

export function useMe() {
  return useQuery({
    queryKey: ["me"],
    queryFn: () => apiFetch<MeResponse>("/api/v1/auth/me"),
  });
}

export function useScanFindings(scanId: string | null) {
  return useQuery({
    queryKey: ["scan-findings", scanId],
    queryFn: () => apiFetch<Finding[]>(`/api/v1/scans/${scanId}/findings`),
    enabled: Boolean(scanId),
  });
}

export function useCreateEndpoint() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (input: { url: string; events: string[]; description?: string }) =>
      apiFetch<WebhookEndpoint>("/api/v1/webhook-endpoints", { method: "POST", body: input }),
    onSuccess: () => void client.invalidateQueries({ queryKey: ["webhook-endpoints"] }),
  });
}

export function useDeleteEndpoint() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (endpointId: string) =>
      apiFetch<void>(`/api/v1/webhook-endpoints/${endpointId}`, { method: "DELETE" }),
    onSuccess: () => void client.invalidateQueries({ queryKey: ["webhook-endpoints"] }),
  });
}

export function useRetryDelivery() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (deliveryId: string) =>
      apiFetch<WebhookDelivery>(`/api/v1/webhook-deliveries/${deliveryId}/retry`, { method: "POST" }),
    onSuccess: () => void client.invalidateQueries({ queryKey: ["webhook-deliveries"] }),
  });
}
