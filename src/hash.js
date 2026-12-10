/**
 * Two-stage PBKDF2-HMAC-SHA256 helpers over Web Crypto (`crypto.subtle`):
 *  1) Client/CLI key stretching: 100,000 iterations with a domain-separated,
 *     email-bound salt (`emdash-auth:<email>`). Note: changing a user's
 *     email requires resetting their password.
 *  2) Server/Worker verification: 5,000 iterations with a random 16-byte
 *     per-user salt, keeping Worker CPU well inside Cloudflare Free's 10 ms cap
 *     while preserving 105,000 total PBKDF2 iterations against D1 leaks.
 */

export const CLIENT_ITERATIONS = 100_000;
export const DEFAULT_ITERATIONS = 5_000;
export const PASSWORD_MIN_LENGTH = 12;
export const PASSWORD_MAX_LENGTH = 256;

const SALT_BYTES = 16;
const KEY_BITS = 256;
const SCHEME = 'pbkdf2';
const HASH_NAME = 'sha256';
const CLIENT_PREFIX = `v1$${SCHEME}$${HASH_NAME}$${CLIENT_ITERATIONS}$`;
const CLIENT_SALT_DOMAIN = 'emdash-auth:';
const CLIENT_SECRET_RE = /^v1\$pbkdf2\$sha256\$100000\$[A-Za-z0-9+/=]{40,48}$/;

/**
 * Encode raw bytes to base64 without Node Buffer dependency.
 * @param {Uint8Array} bytes
 * @returns {string}
 */
function toBase64(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary);
}

/**
 * Decode base64 back to raw bytes.
 * @param {string} base64
 * @returns {Uint8Array}
 */
function fromBase64(base64) {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

/**
 * Derive a 256-bit key using Web Crypto PBKDF2-SHA256.
 * @param {string} input
 * @param {Uint8Array} salt
 * @param {number} iterations
 * @returns {Promise<Uint8Array>}
 */
async function derive(input, salt, iterations) {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(input),
    'PBKDF2',
    false,
    ['deriveBits'],
  );
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt: new Uint8Array(salt), iterations },
    key,
    KEY_BITS,
  );
  return new Uint8Array(bits);
}

/**
 * Constant-time comparison to avoid leaking prefix match timing.
 * @param {Uint8Array} a
 * @param {Uint8Array} b
 * @returns {boolean}
 */
function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

/**
 * Stretch a raw password in the browser/CLI using 100k PBKDF2-SHA256 iterations
 * and an email-bound domain-separated salt.
 * @param {string} email
 * @param {string} password
 * @returns {Promise<string>}
 */
export async function deriveClientSecret(email, password) {
  const normalizedEmail = String(email ?? '').trim().toLowerCase();
  const salt = new TextEncoder().encode(`${CLIENT_SALT_DOMAIN}${normalizedEmail}`);
  const derived = await derive(password, salt, CLIENT_ITERATIONS);
  return `${CLIENT_PREFIX}${toBase64(derived)}`;
}

/**
 * Validate the shape of a client-stretched credential before server hashing.
 * @param {unknown} value
 * @returns {boolean}
 */
export function isValidClientSecret(value) {
  return typeof value === 'string' && CLIENT_SECRET_RE.test(value);
}

/**
 * Hash a client-stretched secret with a fresh 16-byte server salt.
 * @param {string} secret
 * @param {number} [iterations]
 * @returns {Promise<string>}
 */
export async function hashPassword(secret, iterations = DEFAULT_ITERATIONS) {
  const salt = crypto.getRandomValues(new Uint8Array(SALT_BYTES));
  const hash = await derive(secret, salt, iterations);
  return `${SCHEME}$${HASH_NAME}$${iterations}$${toBase64(salt)}$${toBase64(hash)}`;
}

/**
 * Verify a candidate client-stretched secret against a stored PBKDF2 string.
 * @param {string} secret
 * @param {string | null | undefined} stored
 * @returns {Promise<boolean>}
 */
export async function verifyPassword(secret, stored) {
  const parts = String(stored ?? '').split('$');
  if (parts.length !== 5) return false;

  const [scheme, hashName, rawIterations, saltB64, hashB64] = parts;
  if (scheme !== SCHEME || hashName !== HASH_NAME) return false;

  const iterations = Number.parseInt(rawIterations, 10);
  if (!Number.isInteger(iterations) || iterations < 1_000 || iterations > 2_000_000) return false;

  let salt;
  let expected;
  try {
    salt = fromBase64(saltB64);
    expected = fromBase64(hashB64);
  } catch {
    return false;
  }
  if (salt.length === 0 || expected.length === 0) return false;

  const actual = await derive(secret, salt, iterations);
  return timingSafeEqual(actual, expected);
}

/**
 * Check if a stored hash should be upgraded or normalized to target iterations.
 * @param {string | null | undefined} stored
 * @param {number} [iterations]
 * @returns {boolean}
 */
export function needsRehash(stored, iterations = DEFAULT_ITERATIONS) {
  const parts = String(stored ?? '').split('$');
  if (parts.length !== 5) return true;
  const current = Number.parseInt(parts[2], 10);
  return !Number.isInteger(current) || current < iterations;
}

/**
 * Validate raw password constraints before client-side key stretching.
 * @param {unknown} password
 * @returns {string | null}
 */
export function validatePassword(password) {
  if (typeof password !== 'string' || password.length === 0) {
    return 'Password is required.';
  }
  if (password.length < PASSWORD_MIN_LENGTH) {
    return `Password must be at least ${PASSWORD_MIN_LENGTH} characters.`;
  }
  if (password.length > PASSWORD_MAX_LENGTH) {
    return `Password must be at most ${PASSWORD_MAX_LENGTH} characters.`;
  }
  if (password.trim().length === 0) {
    return 'Password cannot contain only whitespace.';
  }
  return null;
}
