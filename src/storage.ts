import { getAuthProviderStorage } from 'emdash/api/route-utils';
import {
  PASSWORD_PROVIDER_ID,
  PASSWORD_STORAGE,
  type AttemptRecord,
  type PasswordRecord,
  type PasswordStorageCollection,
} from './index';

type AuthDb = Parameters<typeof getAuthProviderStorage>[0];

export interface PasswordCollections {
  passwords: PasswordStorageCollection<PasswordRecord>;
  attempts: PasswordStorageCollection<AttemptRecord>;
}

/** Open the namespaced `_plugin_storage` collections for password auth. */
export function passwordCollections(db: AuthDb): PasswordCollections {
  const storage = getAuthProviderStorage(db, PASSWORD_PROVIDER_ID, PASSWORD_STORAGE);
  return {
    passwords: storage.passwords as unknown as PasswordStorageCollection<PasswordRecord>,
    attempts: storage.attempts as unknown as PasswordStorageCollection<AttemptRecord>,
  };
}
