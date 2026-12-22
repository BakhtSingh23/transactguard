import { useState } from "react";
import { ApiError } from "../api/client";
import { useCreateUser, useUpdateUser, useUsers } from "../api/queries";
import { useAuth } from "../auth/AuthContext";
import { Field, PageHeader, StatePanel, when } from "../components/ui";

const ROLES = ["merchant_owner", "merchant_staff"];

export function UsersPage() {
  const { can, user } = useAuth();
  const users = useUsers();
  const update = useUpdateUser();
  const [showAdd, setShowAdd] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const write = can("users:write");

  async function change(id: string, patch: { role?: string; is_active?: boolean }) {
    setError(null);
    try {
      await update.mutateAsync({ id, ...patch });
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Could not update the user.");
    }
  }

  return (
    <>
      <PageHeader
        title="Users"
        subtitle="People who can sign in, and what they are allowed to do."
        actions={
          write ? (
            <button type="button" className="btn btn-primary" onClick={() => setShowAdd(true)}>
              Add user
            </button>
          ) : null
        }
      />

      {error ? <div className="state state-error" role="alert" style={{ padding: 12, marginBottom: 14 }}><div className="state-body">{error}</div></div> : null}

      {users.isLoading ? <StatePanel kind="loading" /> : null}
      {users.isError ? <StatePanel kind="error" body={(users.error as Error).message} /> : null}

      {users.data ? (
        users.data.data.length === 0 ? (
          <StatePanel kind="empty" title="No users" body="Add the first user to this merchant." />
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Email</th>
                  <th>Role</th>
                  <th>State</th>
                  <th>Last sign-in</th>
                  <th>Created</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {users.data.data.map((row) => (
                  <tr key={row.id}>
                    <td>
                      {row.email}
                      {row.id === user?.id ? <span className="faint small"> (you)</span> : null}
                    </td>
                    <td>
                      {write && row.id !== user?.id ? (
                        <select
                          className="select"
                          aria-label={`Role for ${row.email}`}
                          value={row.role}
                          onChange={(event) => void change(row.id, { role: event.target.value })}
                        >
                          {ROLES.map((role) => (
                            <option key={role} value={role}>
                              {role.replace(/_/g, " ")}
                            </option>
                          ))}
                        </select>
                      ) : (
                        <span className="small">{row.role.replace(/_/g, " ")}</span>
                      )}
                    </td>
                    <td>
                      <span className={`badge badge-${row.is_active ? "ok" : "neutral"}`}>
                        {row.is_active ? "active" : "disabled"}
                      </span>
                    </td>
                    <td className="muted small">{when(row.last_login_at)}</td>
                    <td className="muted small">{when(row.created_at)}</td>
                    <td className="right">
                      {write && row.id !== user?.id ? (
                        <button
                          type="button"
                          className={`btn btn-sm ${row.is_active ? "btn-danger" : ""}`}
                          onClick={() => void change(row.id, { is_active: !row.is_active })}
                        >
                          {row.is_active ? "Disable" : "Enable"}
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

      {showAdd ? <AddUserDialog onClose={() => setShowAdd(false)} /> : null}
    </>
  );
}

function AddUserDialog({ onClose }: { onClose: () => void }) {
  const create = useCreateUser();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState("merchant_staff");
  const [error, setError] = useState<string | null>(null);

  async function submit() {
    setError(null);
    if (password.length < 12) {
      setError("Password must be at least 12 characters.");
      return;
    }
    try {
      await create.mutateAsync({ email, password, role });
      onClose();
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Could not create the user.");
    }
  }

  return (
    <div className="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="add-user">
      <div className="modal">
        <h2 id="add-user">Add a user</h2>
        <Field label="Email" htmlFor="user_email">
          <input
            id="user_email"
            className="input"
            type="email"
            value={email}
            onChange={(event) => setEmail(event.target.value)}
          />
        </Field>
        <Field label="Password" htmlFor="user_password" help="At least 12 characters.">
          <input
            id="user_password"
            className="input"
            type="password"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
          />
        </Field>
        <Field label="Role" htmlFor="user_role">
          <select id="user_role" className="select" value={role} onChange={(event) => setRole(event.target.value)}>
            {ROLES.map((value) => (
              <option key={value} value={value}>
                {value.replace(/_/g, " ")}
              </option>
            ))}
          </select>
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
            {create.isPending ? "Creating…" : "Create user"}
          </button>
        </div>
      </div>
    </div>
  );
}
