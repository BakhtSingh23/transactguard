import { useState, type FormEvent } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import { ApiError } from "../api/client";
import { useAuth } from "../auth/AuthContext";
import { Field } from "../components/ui";
import { DEMO_ACCOUNTS, DEMO_MODE, DEMO_PASSWORD } from "../demo/replay";

export function LoginPage() {
  const { login } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const [email, setEmail] = useState(DEMO_MODE ? DEMO_ACCOUNTS[0].email : "");
  const [password, setPassword] = useState(DEMO_MODE ? DEMO_PASSWORD : "");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setError(null);
    setBusy(true);
    try {
      await login(email.trim(), password);
      const from = (location.state as { from?: string } | null)?.from ?? "/";
      navigate(from, { replace: true });
    } catch (caught) {
      setError(
        caught instanceof ApiError ? caught.message : "Could not sign in. Try again.",
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="auth-shell">
      <aside className="auth-brand">
        <div className="auth-brand-top">
          <span className="brand-mark" aria-hidden="true">
            TG
          </span>
          <div>
            <div className="auth-brand-name">TransactGuard</div>
            <div className="auth-brand-sub">Payments &amp; API security</div>
          </div>
        </div>
        <div className="auth-pitch">
          <h2>A payment gateway that gets attacked on purpose.</h2>
          <p>
            Twelve deliberate API flaws live in a sealed copy of the gateway. The scanner finds
            them, proves each one with the captured request and response, and tracks it until a
            later scan verifies the fix.
          </p>
          <ul>
            <li>Evidence per finding, not just a severity label</li>
            <li>Scan comparison: new, fixed, still open</li>
            <li>Hash-chained audit log you can verify</li>
          </ul>
        </div>
        <div className="auth-brand-foot">Simulated payments. No real money, no card networks.</div>
      </aside>

      <div className="auth-panel">
      <form className="auth-card" onSubmit={submit} noValidate>
        <h1>Sign in to TransactGuard</h1>
        <div className="sub">Simulated payments, real API security testing.</div>
        <Field label="Email" htmlFor="email">
          <input
            id="email"
            className="input"
            type="email"
            autoComplete="email"
            required
            value={email}
            onChange={(event) => setEmail(event.target.value)}
          />
        </Field>
        <Field label="Password" htmlFor="password">
          <input
            id="password"
            className="input"
            type="password"
            autoComplete="current-password"
            required
            value={password}
            onChange={(event) => setPassword(event.target.value)}
          />
        </Field>
        {DEMO_MODE ? (
          <div className="demo-note">
            <div className="demo-note-title">Recorded demo accounts</div>
            {DEMO_ACCOUNTS.map((account) => (
              <button
                type="button"
                key={account.email}
                className="demo-account"
                onClick={() => {
                  setEmail(account.email);
                  setPassword(DEMO_PASSWORD);
                }}
              >
                <span>{account.email}</span>
                <span className="faint small">{account.label}</span>
              </button>
            ))}
            <div className="faint small mt-8">
              Sign-in is answered from a recorded response; the password is a placeholder.
            </div>
          </div>
        ) : null}
        {error ? (
          <div className="state state-error" role="alert" style={{ padding: 12, marginBottom: 12 }}>
            <div className="state-body">{error}</div>
          </div>
        ) : null}
        <button className="btn btn-primary" type="submit" disabled={busy} style={{ width: "100%" }}>
          {busy ? "Signing in…" : "Sign in"}
        </button>
        <div className="auth-alt">
          New merchant? <Link to="/register">Create an account</Link>
        </div>
      </form>
      </div>
    </div>
  );
}
