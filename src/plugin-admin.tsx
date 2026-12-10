import { apiFetch, isRecord } from 'emdash/plugin-utils';
import * as React from 'react';
import { deriveClientSecret, validatePassword } from './hash.js';
import { Field, PASSWORD_API, PASSWORD_MIN_LENGTH, postJson, uiStyles } from './ui';

interface AccountStatus {
  email: string;
  hasPassword: boolean;
  updatedAt: string | null;
  isAdmin: boolean;
}

async function loadStatus(): Promise<AccountStatus | null> {
  try {
    const response = await apiFetch(`${PASSWORD_API}/set`);
    if (!response.ok) return null;
    const parsed: unknown = await response.json().catch(() => null);
    if (!isRecord(parsed) || !isRecord(parsed.data)) return null;
    const d = parsed.data;
    return {
      email: typeof d.email === 'string' ? d.email : '',
      hasPassword: d.hasPassword === true,
      updatedAt: typeof d.updatedAt === 'string' ? d.updatedAt : null,
      isAdmin: d.isAdmin === true,
    };
  } catch {
    return null;
  }
}

function OwnPasswordSection({
  status,
  onUpdated,
}: {
  status: AccountStatus;
  onUpdated: () => void;
}) {
  const [current, setCurrent] = React.useState('');
  const [next, setNext] = React.useState('');
  const [confirm, setConfirm] = React.useState('');
  const [error, setError] = React.useState<string | null>(null);
  const [done, setDone] = React.useState<string | null>(null);
  const [busy, setBusy] = React.useState(false);

  const needsCurrent = status.hasPassword && !status.isAdmin;

  async function onSubmit(event: React.SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    if (next !== confirm) {
      setError('Passwords do not match.');
      return;
    }
    const invalid = validatePassword(next);
    if (invalid) {
      setError(invalid);
      return;
    }

    setBusy(true);
    setError(null);
    setDone(null);
    try {
      const clientSecret = await deriveClientSecret(status.email, next);
      const payload: Record<string, unknown> = { clientSecret };
      if (needsCurrent) {
        payload.currentClientSecret = await deriveClientSecret(status.email, current);
      }
      const res = await postJson(`${PASSWORD_API}/set`, payload);
      if (!res.ok) {
        setError(res.message);
        return;
      }
      setCurrent('');
      setNext('');
      setConfirm('');
      setDone(res.data.created === true ? 'Password enabled for this account.' : 'Password updated.');
      onUpdated();
    } finally {
      setBusy(false);
    }
  }

  return (
    <section style={uiStyles.section}>
      <h2 style={uiStyles.heading}>{status.hasPassword ? 'Change your password' : 'Set a password'}</h2>
      <p style={uiStyles.hint}>
        {status.hasPassword
          ? `${status.email} — last updated ${status.updatedAt ? new Date(status.updatedAt).toLocaleString() : 'recently'}`
          : `${status.email} currently signs in with Passkey only.`}
      </p>

      <form onSubmit={onSubmit} style={uiStyles.form}>
        {needsCurrent ? (
          <Field
            id="emdash-pw-own-current"
            label="Current Password"
            type="password"
            value={current}
            onChange={(e) => setCurrent(e.target.value)}
            autoComplete="current-password"
            required
            disabled={busy}
          />
        ) : null}
        <Field
          id="emdash-pw-own-next"
          label="New Password"
          type="password"
          value={next}
          onChange={(e) => setNext(e.target.value)}
          autoComplete="new-password"
          minLength={PASSWORD_MIN_LENGTH}
          required
          disabled={busy}
          hint={`At least ${PASSWORD_MIN_LENGTH} characters.`}
        />
        <Field
          id="emdash-pw-own-confirm"
          label="Confirm New Password"
          type="password"
          value={confirm}
          onChange={(e) => setConfirm(e.target.value)}
          autoComplete="new-password"
          required
          disabled={busy}
        />
        {error ? (
          <p role="alert" style={uiStyles.error}>
            {error}
          </p>
        ) : null}
        {done ? <p style={uiStyles.success}>{done}</p> : null}
        <button type="submit" disabled={busy} style={uiStyles.primaryButton}>
          {busy ? 'Saving...' : 'Save Password'}
        </button>
      </form>
    </section>
  );
}

function AdminManageUserSection() {
  const [email, setEmail] = React.useState('');
  const [password, setPassword] = React.useState('');
  const [error, setError] = React.useState<string | null>(null);
  const [done, setDone] = React.useState<string | null>(null);
  const [busy, setBusy] = React.useState(false);

  async function onSetUser(event: React.SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    const invalid = validatePassword(password);
    if (invalid) {
      setError(invalid);
      return;
    }

    setBusy(true);
    setError(null);
    setDone(null);
    try {
      const clientSecret = await deriveClientSecret(email, password);
      const res = await postJson(`${PASSWORD_API}/set`, { email, clientSecret });
      if (!res.ok) {
        setError(res.message);
        return;
      }
      setPassword('');
      setDone(`Password updated for ${email.trim().toLowerCase()}.`);
    } finally {
      setBusy(false);
    }
  }

  async function onRevoke() {
    if (busy || !email.trim()) return;
    setBusy(true);
    setError(null);
    setDone(null);
    try {
      const res = await postJson(`${PASSWORD_API}/set`, { email }, 'DELETE');
      if (!res.ok) {
        setError(res.message);
        return;
      }
      setDone(`Password login removed for ${email.trim().toLowerCase()}.`);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section style={uiStyles.section}>
      <h2 style={uiStyles.heading}>Manage team account password</h2>
      <p style={uiStyles.hint}>Set or revoke password sign-in for any existing user by email.</p>
      <form onSubmit={onSetUser} style={uiStyles.form}>
        <Field
          id="emdash-pw-target-email"
          label="User Email"
          type="email"
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          autoCapitalize="none"
          spellCheck={false}
          required
          disabled={busy}
        />
        <Field
          id="emdash-pw-target-password"
          label="New Password"
          type="password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          autoComplete="new-password"
          minLength={PASSWORD_MIN_LENGTH}
          required
          disabled={busy}
          hint={`At least ${PASSWORD_MIN_LENGTH} characters.`}
        />
        {error ? (
          <p role="alert" style={uiStyles.error}>
            {error}
          </p>
        ) : null}
        {done ? <p style={uiStyles.success}>{done}</p> : null}
        <div style={{ display: 'flex', gap: '0.625rem' }}>
          <button type="submit" disabled={busy} style={uiStyles.primaryButton}>
            {busy ? 'Saving...' : 'Set User Password'}
          </button>
          <button
            type="button"
            disabled={busy || !email.trim()}
            onClick={onRevoke}
            style={uiStyles.dangerButton}
          >
            Revoke
          </button>
        </div>
      </form>
    </section>
  );
}

/** Admin page mounted at /_emdash/admin/plugins/password-auth/. */
export function PasswordPage() {
  const [status, setStatus] = React.useState<AccountStatus | null>(null);
  const [loading, setLoading] = React.useState(true);

  const refresh = React.useCallback(async () => {
    setLoading(true);
    setStatus(await loadStatus());
    setLoading(false);
  }, []);

  React.useEffect(() => {
    void refresh();
  }, [refresh]);

  if (loading) return <p style={uiStyles.hint}>Loading password settings...</p>;
  if (!status) return <p style={uiStyles.error}>Failed to load password settings.</p>;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem', maxWidth: '34rem' }}>
      <OwnPasswordSection status={status} onUpdated={() => void refresh()} />
      {status.isAdmin ? <AdminManageUserSection /> : null}
    </div>
  );
}

export const pages = {
  '/': PasswordPage,
};
