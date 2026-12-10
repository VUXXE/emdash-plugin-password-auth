import { apiFetch, isRecord } from 'emdash/plugin-utils';
import * as React from 'react';

export const PASSWORD_API = '/_emdash/api/auth/password';
export const PASSWORD_MIN_LENGTH = 12;

export const uiStyles = {
  form: {
    display: 'flex',
    flexDirection: 'column',
    gap: '0.875rem',
    width: '100%',
  } satisfies React.CSSProperties,
  field: {
    display: 'flex',
    flexDirection: 'column',
    gap: '0.35rem',
  } satisfies React.CSSProperties,
  label: {
    fontSize: '0.875rem',
    fontWeight: 500,
    color: 'var(--color-kumo-default)',
  } satisfies React.CSSProperties,
  input: {
    width: '100%',
    padding: '0.55rem 0.75rem',
    borderRadius: '0.375rem',
    border: '1px solid var(--color-kumo-line)',
    backgroundColor: 'var(--color-kumo-base)',
    color: 'var(--color-kumo-default)',
    fontSize: '0.875rem',
  } satisfies React.CSSProperties,
  button: {
    width: '100%',
    padding: '0.6rem 0.9rem',
    borderRadius: '0.375rem',
    border: '1px solid var(--color-kumo-line)',
    backgroundColor: 'var(--color-kumo-elevated)',
    color: 'var(--color-kumo-default)',
    fontSize: '0.875rem',
    fontWeight: 500,
    cursor: 'pointer',
  } satisfies React.CSSProperties,
  primaryButton: {
    width: '100%',
    padding: '0.6rem 0.9rem',
    borderRadius: '0.375rem',
    border: '1px solid transparent',
    backgroundColor: 'var(--color-kumo-brand, #1B48E8)',
    color: '#ffffff',
    fontSize: '0.875rem',
    fontWeight: 500,
    cursor: 'pointer',
  } satisfies React.CSSProperties,
  dangerButton: {
    padding: '0.55rem 0.9rem',
    borderRadius: '0.375rem',
    border: '1px solid var(--color-kumo-danger)',
    backgroundColor: 'transparent',
    color: 'var(--color-kumo-danger)',
    fontSize: '0.875rem',
    fontWeight: 500,
    cursor: 'pointer',
  } satisfies React.CSSProperties,
  section: {
    padding: '1.25rem',
    borderRadius: '0.5rem',
    border: '1px solid var(--color-kumo-line)',
    backgroundColor: 'var(--color-kumo-base)',
    display: 'flex',
    flexDirection: 'column',
    gap: '0.875rem',
  } satisfies React.CSSProperties,
  heading: {
    margin: 0,
    fontSize: '1.05rem',
    fontWeight: 600,
    color: 'var(--color-kumo-default)',
  } satisfies React.CSSProperties,
  hint: {
    margin: 0,
    fontSize: '0.8125rem',
    color: 'var(--color-kumo-subtle)',
  } satisfies React.CSSProperties,
  error: {
    margin: 0,
    padding: '0.65rem 0.75rem',
    borderRadius: '0.375rem',
    backgroundColor: 'color-mix(in srgb, var(--color-kumo-danger, #dc2626) 12%, transparent)',
    color: 'var(--color-kumo-danger, #dc2626)',
    fontSize: '0.8125rem',
  } satisfies React.CSSProperties,
  success: {
    margin: 0,
    padding: '0.65rem 0.75rem',
    borderRadius: '0.375rem',
    backgroundColor: 'color-mix(in srgb, #16a34a 14%, transparent)',
    color: '#16a34a',
    fontSize: '0.8125rem',
  } satisfies React.CSSProperties,
};

export interface FieldProps extends React.InputHTMLAttributes<HTMLInputElement> {
  label: string;
  id: string;
  hint?: string;
}

/** Accessible labeled input field shared across login, setup, and settings forms. */
export function Field({ label, id, hint, ...inputProps }: FieldProps) {
  return (
    <div style={uiStyles.field}>
      <label htmlFor={id} style={uiStyles.label}>
        {label}
      </label>
      <input id={id} style={uiStyles.input} {...inputProps} />
      {hint ? <p style={uiStyles.hint}>{hint}</p> : null}
    </div>
  );
}

export type JsonPostResult =
  | { ok: true; data: Record<string, unknown> }
  | { ok: false; message: string };

/** Submit JSON through EmDash's CSRF-aware apiFetch helper. */
export async function postJson(
  url: string,
  payload: Record<string, unknown>,
  method: 'POST' | 'DELETE' = 'POST',
): Promise<JsonPostResult> {
  try {
    const response = await apiFetch(url, {
      method,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const parsed: unknown = await response.json().catch(() => null);
    if (response.ok) {
      const data = isRecord(parsed) && isRecord(parsed.data) ? parsed.data : {};
      return { ok: true, data };
    }
    const err = isRecord(parsed) && isRecord(parsed.error) ? parsed.error : null;
    const message =
      err && typeof err.message === 'string'
        ? err.message
        : `Request failed (${response.status})`;
    return { ok: false, message };
  } catch (err) {
    return {
      ok: false,
      message: err instanceof Error ? err.message : 'Network error. Please retry.',
    };
  }
}

/** Restrict post-login redirects strictly to same-origin relative paths. */
export function safeRedirect(target: unknown): string {
  if (typeof target !== 'string') return '/_emdash/admin';
  if (!target.startsWith('/') || target.startsWith('//')) return '/_emdash/admin';
  return target;
}
