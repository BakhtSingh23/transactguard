import { Link, Navigate, Route, Routes, useLocation } from "react-router-dom";
import type { ReactNode } from "react";
import { useAuth } from "./auth/AuthContext";
import { Layout } from "./components/Layout";
import { StatePanel } from "./components/ui";
import { LoginPage } from "./pages/Login";
import { RegisterPage } from "./pages/Register";
import { OverviewPage } from "./pages/Overview";
import { PaymentsPage } from "./pages/Payments";
import { PaymentDetailPage } from "./pages/PaymentDetail";
import { WebhooksPage } from "./pages/Webhooks";
import { ScansPage } from "./pages/Scans";
import { FindingsPage } from "./pages/Findings";
import { FindingDetailPage } from "./pages/FindingDetail";
import { ComparePage } from "./pages/Compare";
import { AuditLogPage } from "./pages/AuditLog";
import { UsersPage } from "./pages/Users";

function RequireAuth({ children }: { children: ReactNode }) {
  const { user, ready } = useAuth();
  const location = useLocation();
  if (!ready) {
    return (
      <div className="auth-shell">
        <StatePanel kind="loading" />
      </div>
    );
  }
  if (!user) {
    return <Navigate to="/login" replace state={{ from: location.pathname }} />;
  }
  return <>{children}</>;
}

function Guarded({ permission, children }: { permission: string; children: ReactNode }) {
  const { can } = useAuth();
  if (!can(permission)) {
    return (
      <StatePanel
        kind="denied"
        action={
          <Link to="/" className="btn btn-sm mt-8">
            Back to overview
          </Link>
        }
      />
    );
  }
  return <>{children}</>;
}

export function App() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route path="/register" element={<RegisterPage />} />
      <Route
        element={
          <RequireAuth>
            <Layout />
          </RequireAuth>
        }
      >
        <Route
          index
          element={
            <Guarded permission="auth:me">
              <OverviewPage />
            </Guarded>
          }
        />
        <Route
          path="payments"
          element={
            <Guarded permission="payments:read">
              <PaymentsPage />
            </Guarded>
          }
        />
        <Route
          path="payments/:paymentId"
          element={
            <Guarded permission="payments:read">
              <PaymentDetailPage />
            </Guarded>
          }
        />
        <Route
          path="webhooks"
          element={
            <Guarded permission="webhooks:read">
              <WebhooksPage />
            </Guarded>
          }
        />
        <Route
          path="scans"
          element={
            <Guarded permission="scans:read">
              <ScansPage />
            </Guarded>
          }
        />
        <Route
          path="findings"
          element={
            <Guarded permission="findings:read">
              <FindingsPage />
            </Guarded>
          }
        />
        <Route
          path="findings/:findingId"
          element={
            <Guarded permission="findings:read">
              <FindingDetailPage />
            </Guarded>
          }
        />
        <Route
          path="compare"
          element={
            <Guarded permission="scans:read">
              <ComparePage />
            </Guarded>
          }
        />
        <Route
          path="audit-logs"
          element={
            <Guarded permission="audit:read">
              <AuditLogPage />
            </Guarded>
          }
        />
        <Route
          path="users"
          element={
            <Guarded permission="users:read">
              <UsersPage />
            </Guarded>
          }
        />
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
