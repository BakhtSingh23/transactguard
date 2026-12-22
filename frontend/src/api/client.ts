/**
 * One fetch wrapper for the whole app.
 *
 * The access token lives in memory only (never localStorage). The refresh token
 * is an HttpOnly cookie the browser sends for us. A 401 with token_expired
 * triggers one refresh attempt and one retry.
 */

export class ApiError extends Error {
  status: number;
  code: string;
  requestId: string;
  details?: unknown;

  constructor(status: number, code: string, message: string, requestId: string, details?: unknown) {
    super(message);
    this.status = status;
    this.code = code;
    this.requestId = requestId;
    this.details = details;
  }
}

type TokenReader = () => string | null;
type TokenWriter = (token: string | null) => void;
type RefreshFn = () => Promise<boolean>;

let readToken: TokenReader = () => null;
let writeToken: TokenWriter = () => {};
let refreshSession: RefreshFn = async () => false;

export function configureApiClient(options: {
  getToken: TokenReader;
  setToken: TokenWriter;
  refresh: RefreshFn;
}) {
  readToken = options.getToken;
  writeToken = options.setToken;
  refreshSession = options.refresh;
}

export interface RequestOptions {
  method?: "GET" | "POST" | "PATCH" | "DELETE";
  body?: unknown;
  headers?: Record<string, string>;
  signal?: AbortSignal;
  retryOnAuth?: boolean;
}

const BASE = "";

async function parse(response: Response): Promise<unknown> {
  const text = await response.text();
  if (!text) return null;
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

export async function apiFetch<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const { method = "GET", body, headers = {}, signal, retryOnAuth = true } = options;
  const requestHeaders: Record<string, string> = { Accept: "application/json", ...headers };
  const token = readToken();
  if (token) requestHeaders.Authorization = `Bearer ${token}`;
  if (body !== undefined) requestHeaders["Content-Type"] = "application/json";

  const response = await fetch(`${BASE}${path}`, {
    method,
    headers: requestHeaders,
    body: body === undefined ? undefined : JSON.stringify(body),
    credentials: "include",
    signal,
  });

  if (response.status === 401 && retryOnAuth) {
    const payload = (await parse(response)) as { error?: { code?: string } } | null;
    const code = payload?.error?.code;
    if (code === "token_expired" || code === "invalid_token" || code === "unauthorized") {
      const refreshed = await refreshSession();
      if (refreshed) {
        return apiFetch<T>(path, { ...options, retryOnAuth: false });
      }
      writeToken(null);
    }
  }

  if (!response.ok) {
    const payload = (await parse(response)) as
      | { error?: { code?: string; message?: string; request_id?: string; details?: unknown } }
      | null;
    const error = payload?.error;
    throw new ApiError(
      response.status,
      error?.code ?? "request_failed",
      error?.message ?? `Request failed with status ${response.status}.`,
      error?.request_id ?? "-",
      error?.details,
    );
  }

  if (response.status === 204) return undefined as T;
  return (await parse(response)) as T;
}

/** Download a file that needs the bearer token, e.g. a scan report. */
export async function apiDownload(path: string, filename: string): Promise<void> {
  const token = readToken();
  const response = await fetch(`${BASE}${path}`, {
    headers: token ? { Authorization: `Bearer ${token}` } : {},
    credentials: "include",
  });
  if (!response.ok) {
    throw new ApiError(response.status, "download_failed", "Could not download the report.", "-");
  }
  const blob = await response.blob();
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}

export function queryString(params: Record<string, string | number | boolean | undefined | null>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === "") continue;
    search.set(key, String(value));
  }
  const text = search.toString();
  return text ? `?${text}` : "";
}
