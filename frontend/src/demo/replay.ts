/**
 * Recorded demo mode for the static showcase.
 *
 * The build that ships to GitHub Pages has no API behind it, so every request is
 * answered from `recordings.json`: real responses captured from the running stack
 * while a scan of the flawed lab was on screen. Nothing here invents data, and
 * nothing here can write.
 *
 * The default build never imports this: `VITE_DEMO_MODE` is unset, so
 * `DEMO_MODE` is false and `installReplay` returns immediately.
 */
import recordings from "./recordings.json";

export const DEMO_MODE = import.meta.env.VITE_DEMO_MODE === "1";

export const DEMO_PASSWORD = "demo-password-123456";

export const DEMO_ACCOUNTS = [
  { email: "analyst@transactguard.test", label: "Security analyst: scans, findings, evidence" },
  { email: "northwind@demo.test", label: "Merchant owner: payments and webhooks" },
  { email: "auditor@transactguard.test", label: "Auditor: hash-chained audit log" },
];

interface Entry {
  role: string;
  method: string;
  path: string;
  status: number;
  body: unknown;
  requestBody: { email?: string } | null;
}

const ROLE_KEY = "tg_demo_role";
const UUID = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi;

const entries = recordings as Entry[];

const ROLE_FOR_EMAIL: Record<string, string> = {
  "northwind@demo.test": "merchant_owner",
  "staff@northwind.test": "merchant_owner",
  "lumen@demo.test": "merchant_owner",
  "analyst@transactguard.test": "security_analyst",
  "auditor@transactguard.test": "auditor",
  "admin@transactguard.test": "security_analyst",
};

function normalize(path: string): string {
  return path.replace(UUID, ":id");
}

function currentRole(): string {
  return sessionStorage.getItem(ROLE_KEY) ?? "security_analyst";
}

function match(role: string, method: string, path: string): Entry | undefined {
  const exact = entries.find((e) => e.role === role && e.method === method && e.path === path);
  if (exact) return exact;
  const wanted = normalize(path);
  const sameShape = entries.find(
    (e) => e.role === role && e.method === method && normalize(e.path) === wanted,
  );
  if (sameShape) return sameShape;
  // A role may not have recorded this screen; fall back to any role's recording.
  const anyRole = entries.find((e) => e.method === method && e.path === path);
  if (anyRole) return anyRole;
  return entries.find((e) => e.method === method && normalize(e.path) === wanted);
}

export function installReplay(): void {
  if (!DEMO_MODE) return;
  const original = window.fetch.bind(window);

  window.fetch = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const raw = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    const url = new URL(raw, window.location.origin);
    if (!url.pathname.startsWith("/api/")) return original(input as RequestInfo, init);

    const method = (init?.method ?? "GET").toUpperCase();
    const path = url.pathname + url.search;

    // Sign-in: remember which role's recordings to serve from now on.
    if (path.startsWith("/api/v1/auth/login") && method === "POST") {
      let email: string | undefined;
      try {
        email = JSON.parse(String(init?.body ?? "{}")).email;
      } catch {
        email = undefined;
      }
      const role = (email && ROLE_FOR_EMAIL[email]) || "security_analyst";
      sessionStorage.setItem(ROLE_KEY, role);
      const entry = match(role, method, path);
      await pause();
      return entry ? respond(entry) : notRecorded(path);
    }

    if (method !== "GET") {
      await pause();
      return new Response(
        JSON.stringify({
          error: {
            code: "demo_read_only",
            message: "This is a recorded demo. Writes are disabled; run the stack to try them.",
          },
        }),
        { status: 403, headers: { "Content-Type": "application/json" } },
      );
    }

    const entry = match(currentRole(), method, path);
    await pause();
    return entry ? respond(entry) : notRecorded(path);
  };
}

function pause(): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, 140));
}

function respond(entry: Entry): Response {
  return new Response(JSON.stringify(entry.body), {
    status: entry.status,
    headers: { "Content-Type": "application/json", "X-Demo-Replay": "recorded" },
  });
}

function notRecorded(path: string): Response {
  return new Response(
    JSON.stringify({
      error: {
        code: "not_recorded",
        message: `This screen was not captured in the recorded demo (${path}).`,
      },
    }),
    { status: 404, headers: { "Content-Type": "application/json" } },
  );
}
