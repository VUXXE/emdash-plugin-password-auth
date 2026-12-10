import * as React from 'react';
import { deriveClientSecret, validatePassword } from './hash.js';
import { Field, PASSWORD_API, PASSWORD_MIN_LENGTH, postJson, safeRedirect, uiStyles } from './ui';

/** Entry tile rendered in the "Or continue with" section on /_emdash/admin/login. */
export function LoginButton() {
  return (
    <button type="button" style={uiStyles.button}>
      Email &amp; Password
    </button>
  );
}

/** Email + password sign-in form with 100k browser-side PBKDF2 stretching. */
export function LoginForm() {
  const [email, setEmail] = React.useState('');
  const [password, setPassword] = React.useState('');
  const [error, setError] = React.useState<string | null>(null);
  const [busy, setBusy] = React.useState(false);

  async function handleSubmit(event: React.SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      const clientSecret = await deriveClientSecret(email, password);
      const result = await postJson(`${PASSWORD_API}/login`, { email, clientSecret });
      if (!result.ok) {
        setError(result.message);
        return;
      }
      window.location.assign(safeRedirect(result.data.redirect));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={handleSubmit} style={uiStyles.form}>
      <Field
        id="emdash-pw-email"
        label="Email"
        type="email"
        value={email}
        onChange={(e) => setEmail(e.target.value)}
        autoComplete="username"
        autoCapitalize="none"
        spellCheck={false}
        required
        disabled={busy}
      />
      <Field
        id="emdash-pw-password"
        label="Password"
        type="password"
        value={password}
        onChange={(e) => setPassword(e.target.value)}
        autoComplete="current-password"
        required
        disabled={busy}
      />
      {error ? (
        <p role="alert" style={uiStyles.error}>
          {error}
        </p>
      ) : null}
      <button type="submit" disabled={busy} style={uiStyles.primaryButton}>
        {busy ? 'Signing in...' : 'Sign in with Password'}
      </button>
    </form>
  );
}

/** First-admin setup step for fresh databases without passkey hardware. */
export function SetupStep({ onComplete }: { onComplete: () => void }) {
  const [name, setName] = React.useState('');
  const [email, setEmail] = React.useState('');
  const [password, setPassword] = React.useState('');
  const [confirm, setConfirm] = React.useState('');
  const [error, setError] = React.useState<string | null>(null);
  const [busy, setBusy] = React.useState(false);

  async function handleSubmit(event: React.SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    if (password !== confirm) {
      setError('Passwords do not match.');
      return;
    }
    const invalid = validatePassword(password);
    if (invalid) {
      setError(invalid);
      return;
    }

    setBusy(true);
    setError(null);
    try {
      const clientSecret = await deriveClientSecret(email, password);
      const result = await postJson(`${PASSWORD_API}/setup`, { name, email, clientSecret });
      if (!result.ok) {
        setError(result.message);
        return;
      }
      onComplete();
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={handleSubmit} style={uiStyles.form}>
      <Field
        id="emdash-pw-setup-name"
        label="Name"
        type="text"
        value={name}
        onChange={(e) => setName(e.target.value)}
        autoComplete="name"
        disabled={busy}
      />
      <Field
        id="emdash-pw-setup-email"
        label="Email"
        type="email"
        value={email}
        onChange={(e) => setEmail(e.target.value)}
        autoComplete="username"
        autoCapitalize="none"
        spellCheck={false}
        required
        disabled={busy}
      />
      <Field
        id="emdash-pw-setup-password"
        label="Password"
        type="password"
        value={password}
        onChange={(e) => setPassword(e.target.value)}
        autoComplete="new-password"
        minLength={PASSWORD_MIN_LENGTH}
        required
        disabled={busy}
        hint={`At least ${PASSWORD_MIN_LENGTH} characters.`}
      />
      <Field
        id="emdash-pw-setup-confirm"
        label="Confirm Password"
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
      <button type="submit" disabled={busy} style={uiStyles.primaryButton}>
        {busy ? 'Creating admin...' : 'Create Admin Account'}
      </button>
    </form>
  );
}
