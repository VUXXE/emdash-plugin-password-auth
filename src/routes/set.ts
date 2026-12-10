import type { APIContext, APIRoute } from 'astro';
import { apiError, apiSuccess } from 'emdash/api/route-utils';
import { hashPassword, isValidClientSecret, verifyPassword } from '../hash.js';
import { passwordCollections } from '../storage';

export const prerender = false;

const ROLE_ADMIN = 50;

interface ResolvedTarget {
  id: string;
  email: string;
  isAdmin: boolean;
  isSelf: boolean;
}

async function resolveTarget(
  context: APIContext,
  params: Record<string, unknown>,
): Promise<ResolvedTarget | Response> {
  const { emdash, user } = context.locals;
  if (!emdash?.db) return apiError('NOT_CONFIGURED', 'EmDash is not initialized', 500);
  if (!user) return apiError('UNAUTHORIZED', 'Sign in first.', 401);

  const isAdmin = user.role >= ROLE_ADMIN;
  const requestedId = typeof params.userId === 'string' ? params.userId : undefined;
  const requestedEmail =
    typeof params.email === 'string' ? params.email.trim().toLowerCase() : undefined;

  if (!requestedId && !requestedEmail) {
    return { id: user.id, email: user.email, isAdmin, isSelf: true };
  }

  const row = await emdash.db
    .selectFrom('users')
    .select(['id', 'email'])
    .where((eb) =>
      requestedId ? eb('id', '=', requestedId) : eb('email', '=', requestedEmail as string),
    )
    .executeTakeFirst();

  if (!row) return apiError('NOT_FOUND', 'No account with that email or id.', 404);

  const isSelf = row.id === user.id;
  if (!isSelf && !isAdmin) {
    return apiError('FORBIDDEN', "Only an admin can change another user's password.", 403);
  }

  return { id: row.id, email: row.email, isAdmin, isSelf };
}

/** Check whether a user currently has password auth enabled. */
export const GET: APIRoute = async (context) => {
  const resolved = await resolveTarget(context, Object.fromEntries(context.url.searchParams));
  if (resolved instanceof Response) return resolved;

  const { passwords } = passwordCollections(context.locals.emdash!.db);
  const existing = await passwords.get(resolved.id);

  return apiSuccess({
    email: resolved.email,
    hasPassword: Boolean(existing?.hash),
    updatedAt: existing?.updatedAt ?? null,
    isAdmin: resolved.isAdmin,
  });
};

/** Set or update a user's client-stretched password (session + CSRF required). */
export const POST: APIRoute = async (context) => {
  const body = ((await context.request.json().catch(() => null)) ?? {}) as Record<string, unknown>;
  const resolved = await resolveTarget(context, body);
  if (resolved instanceof Response) return resolved;

  if (!isValidClientSecret(body.clientSecret)) {
    return apiError('VALIDATION_ERROR', 'Invalid client-stretched credential format.', 400);
  }

  const { passwords } = passwordCollections(context.locals.emdash!.db);
  const existing = await passwords.get(resolved.id);

  if (existing?.hash && resolved.isSelf && !resolved.isAdmin) {
    if (
      !isValidClientSecret(body.currentClientSecret) ||
      !(await verifyPassword(body.currentClientSecret, existing.hash))
    ) {
      return apiError('UNAUTHORIZED', 'Current password is incorrect.', 401);
    }
  }

  await passwords.put(resolved.id, {
    hash: await hashPassword(body.clientSecret),
    updatedAt: new Date().toISOString(),
    updatedBy: context.locals.user?.id,
  });

  return apiSuccess({
    success: true,
    email: resolved.email,
    created: !existing?.hash,
  });
};

/** Remove password login for the caller or an admin-targeted account. */
export const DELETE: APIRoute = async (context) => {
  const body = ((await context.request.json().catch(() => null)) ?? {}) as Record<string, unknown>;
  const resolved = await resolveTarget(context, body);
  if (resolved instanceof Response) return resolved;

  const { passwords } = passwordCollections(context.locals.emdash!.db);
  const removed = await passwords.delete(resolved.id);

  return apiSuccess({ success: true, email: resolved.email, removed });
};
