export type AuthErrorCode =
  | "UNAUTHORIZED"
  | "FORBIDDEN"
  | "LOCKED_OUT"
  | "LOCKED"
  | "INVALID_PIN"
  | "SETUP_REQUIRED"
  | "INVALID_ROLE"
  | "INVALID_ORIGIN"
  | "INVALID_PAYLOAD"
  | "PASSKEY_CHALLENGE_EXPIRED"
  | "PASSKEY_VERIFY_FAILED"
  | "PASSKEY_NOT_REGISTERED"
  | "PASSKEY_UNKNOWN"
  | "QR_SESSION_EXPIRED";

export class AuthDomainError extends Error {
  readonly code: AuthErrorCode;
  readonly statusCode: 400 | 401 | 403 | 404 | 500;

  constructor(code: AuthErrorCode, message: string, statusCode: 400 | 401 | 403 | 404 | 500) {
    super(message);
    this.name = "AuthDomainError";
    this.code = code;
    this.statusCode = statusCode;
  }
}
