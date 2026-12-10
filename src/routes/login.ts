import type { APIRoute } from 'astro';
import { apiError, apiSuccess } from 'emdash/api/route-utils';
import {
  DEFAULT_ITERATIONS,
  hashPassword,
  isValidClientSecret,
  needsRehash,
  verifyPassword,
} from '../hash.js';
import type { AttemptRecord } from '../index';
import { passwordCollections } from '../storage';

export const prerender = false;

const MAX_FAILURES = 5;
const WINDOW_MS = 15 * 60_000;
const LOCKOUT_MS = 15 * 60_000;
const GENERIC_FAILURE = 'Incorrect email or password.';

/** Verify email + client-stretched PBKDF2 credential and issue an Astro session cookie. */
export const POST: APIRoute = async ({ request, locals, session }) => {
  const { emdash } = locals;
  if (!emdash?.db) return apiError('NOT_CONFIGURED', 'EmDash is not initialized', 500);
  if (!session) return apiError('NOT_CONFIGURED', 'Sessions are not configured', 500);

  const body = (await request.json().catch(() => null)) as Record<string, unknown> | null;
  const email = typeof body?.email === 'string' ? body.email.trim().toLowerCase() : '';
  const clientSecret: unknown = body?.clientSecret;

  if (!email || typeof clientSecret !== 'string' || !clientSecret) {
    return apiError('VALIDATION_ERROR', 'Email and password are required.', 400);
  }

  const { passwords, attempts } = passwordCollections(emdash.db);
  const now = Date.now();
  const attempt = await attempts.get(email);

  if (attempt?.lockedUntil && attempt.lockedUntil > now) {
    const retryAfter = Math.ceil((attempt.lockedUntil - now) / 1000);
    return new Response(
      JSON.stringify({
        error: {
          code: 'TOO_MANY_ATTEMPTS',
          message: 'Too many failed attempts. Try again later.',
        },
      }),
      {
        status: 429,
        headers: {
          'Content-Type': 'application/json',
          'Retry-After': String(retryAfter),
        },
      },
    );
  }

  const recordFailure = async (): Promise<Response> => {
    const expired = !attempt || now - attempt.firstAt > WINDOW_MS;
    const failures = expired ? 1 : attempt.failures + 1;
    const next: AttemptRecord = { failures, firstAt: expired ? now : attempt.firstAt };
    if (failures >= MAX_FAILURES) next.lockedUntil = now + LOCKOUT_MS;
    await attempts.put(email, next);
    return apiError('UNAUTHORIZED', GENERIC_FAILURE, 401);
  };

  if (!isValidClientSecret(clientSecret)) {
    await hashPassword(String(body?.clientSecret ?? '').slice(0, 128));
    return recordFailure();
  }

  const user = await emdash.db
    .selectFrom('users')
    .select(['id', 'email', 'name', 'role', 'disabled'])
    .where('email', '=', email)
    .executeTakeFirst();

  const stored = user ? await passwords.get(user.id) : null;

  if (!user || user.disabled === 1 || !stored?.hash) {
    // Burn equal server-side KDF work to avoid timing-based account enumeration.
    await hashPassword(clientSecret);
    return recordFailure();
  }

  if (!(await verifyPassword(clientSecret, stored.hash))) {
    return recordFailure();
  }

  await attempts.delete(email);
  if (needsRehash(stored.hash, DEFAULT_ITERATIONS)) {
    await passwords.put(user.id, {
      ...stored,
      hash: await hashPassword(clientSecret),
      updatedAt: new Date().toISOString(),
    });
  }

  session.set('user', { id: user.id });

  return apiSuccess({
    success: true,
    redirect: '/_emdash/admin',
    user: { id: user.id, email: user.email, name: user.name, role: user.role },
  });
};
