export declare const CLIENT_ITERATIONS: number;
export declare const DEFAULT_ITERATIONS: number;
export declare const PASSWORD_MIN_LENGTH: number;
export declare const PASSWORD_MAX_LENGTH: number;

export declare function deriveClientSecret(email: string, password: string): Promise<string>;
export declare function isValidClientSecret(value: unknown): value is string;
export declare function hashPassword(secret: string, iterations?: number): Promise<string>;
export declare function verifyPassword(
  secret: string,
  stored: string | null | undefined,
): Promise<boolean>;
export declare function needsRehash(
  stored: string | null | undefined,
  iterations?: number,
): boolean;
export declare function validatePassword(password: unknown): string | null;
