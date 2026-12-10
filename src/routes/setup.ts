import type { APIRoute } from 'astro';
import { apiError, apiSuccess, finalizeSetup, OptionsRepository } from 'emdash/api/route-utils';
import { hashPassword, isValidClientSecret } from '../hash.js';
import { passwordCollections } from '../storage';
import { generateUlid } from '../ulid';

export const prerender = false;

const ROLE_ADMIN = 50;

/** Bootstrap the first admin account on a fresh install without passkey hardware. */
export const POST: APIRoute = async ({ request, locals, session }) => {
  const { emdash } = locals;
  if (!emdash?.db) return apiError('NOT_CONFIGURED', 'EmDash is not initialized', 500);

  const options = new OptionsRepository(emdash.db);
  const setupComplete = await options.get('emdash:setup_complete');
  if (setupComplete === true || setupComplete === 'true') {
    return apiError('SETUP_COMPLETE', 'Setup is already complete.', 400);
  }

  const existing = await emdash.db.selectFrom('users').select('id').limit(1).executeTakeFirst();
  if (existing) {
    return apiError('ADMIN_EXISTS', 'An account already exists — sign in instead.', 400);
  }

  const body = ((await request.json().catch(() => null)) ?? {}) as Record<string, unknown>;
  const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
  const name = typeof body.name === 'string' && body.name.trim() ? body.name.trim() : null;

  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return apiError('VALIDATION_ERROR', 'Enter a valid email address.', 400);
  }
  if (!isValidClientSecret(body.clientSecret)) {
    return apiError('VALIDATION_ERROR', 'Invalid client-stretched credential format.', 400);
  }

  const now = new Date().toISOString();
  const userId = generateUlid();

  await emdash.db
    .insertInto('users')
    .values({
      id: userId,
      email,
      name,
      role: ROLE_ADMIN,
      email_verified: 1,
      created_at: now,
      updated_at: now,
    })
    .execute();

  const { passwords } = passwordCollections(emdash.db);
  await passwords.put(userId, {
    hash: await hashPassword(body.clientSecret),
    updatedAt: now,
    updatedBy: 'setup',
  });

  await finalizeSetup(emdash.db);
  session?.set('user', { id: userId });

  return apiSuccess({
    success: true,
    redirect: '/_emdash/admin',
    user: { id: userId, email, name, role: ROLE_ADMIN },
  });
};
