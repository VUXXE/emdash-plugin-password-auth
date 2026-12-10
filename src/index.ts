import type { AuthProviderDescriptor, PluginDescriptor } from 'emdash';

export const PASSWORD_PROVIDER_ID = 'password';
export const PASSWORD_PLUGIN_ID = 'password-auth';
export const PASSWORD_PLUGIN_VERSION = '1.0.0';

export const PASSWORD_STORAGE: Record<string, { indexes: Array<string | string[]> }> = {
  passwords: { indexes: [] },
  attempts: { indexes: [] },
};

export interface PasswordRecord {
  hash: string;
  updatedAt: string;
  updatedBy?: string;
}

export interface AttemptRecord {
  failures: number;
  firstAt: number;
  lockedUntil?: number;
}

export interface PasswordStorageCollection<T> {
  get(id: string): Promise<T | null>;
  put(id: string, data: T): Promise<void>;
  delete(id: string): Promise<boolean>;
}

export interface PasswordAuthOptions {
  /** Label shown on the login page button. Defaults to "Email & Password". */
  label?: string;
}

/** Auth provider descriptor registered in emdash({ authProviders: [...] }). */
export function passwordAuth(options: PasswordAuthOptions = {}): AuthProviderDescriptor {
  return {
    id: PASSWORD_PROVIDER_ID,
    label: options.label ?? 'Email & Password',
    adminEntry: 'emdash-plugin-password-auth/admin',
    routes: [
      {
        pattern: '/_emdash/api/auth/password/login',
        entrypoint: 'emdash-plugin-password-auth/routes/login',
      },
      {
        pattern: '/_emdash/api/auth/password/set',
        entrypoint: 'emdash-plugin-password-auth/routes/set',
      },
      {
        pattern: '/_emdash/api/auth/password/setup',
        entrypoint: 'emdash-plugin-password-auth/routes/setup',
      },
    ],
    publicRoutes: [
      '/_emdash/api/auth/password/login',
      '/_emdash/api/auth/password/setup',
    ],
  };
}

/** Companion EmDash plugin mounting the Password management page inside admin. */
export function passwordAuthPlugin(): PluginDescriptor {
  return {
    id: PASSWORD_PLUGIN_ID,
    displayName: 'Password Auth',
    description: 'Manage email & password login on Cloudflare Workers Free tier.',
    version: PASSWORD_PLUGIN_VERSION,
    format: 'native',
    entrypoint: 'emdash-plugin-password-auth/plugin',
    adminEntry: 'emdash-plugin-password-auth/plugin-admin',
    adminPages: [{ path: '/', label: 'Password', icon: 'key' }],
  };
}
