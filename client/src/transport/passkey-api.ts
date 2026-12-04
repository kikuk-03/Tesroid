import type {
  AuthenticationResponseJSON,
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
  RegistrationResponseJSON,
} from "@simplewebauthn/browser";
import type {
  PasskeyQrStartResponse,
  PasskeyQrStatusResponse,
  PasskeySummary,
  SessionRole,
} from "@tesroid/shared";
import type { FetchLike, RestApiResult } from "./ports.js";

type PasskeyLoginRole = Extract<SessionRole, "PRIMARY" | "SECONDARY_STREAMING">;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export class PasskeyApiClient {
  private readonly baseUrl: string;
  private readonly fetchImpl: FetchLike;

  constructor(baseUrl = "", fetchImpl?: FetchLike) {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.fetchImpl = fetchImpl ?? ((input, init) => globalThis.fetch(input, init));
  }

  listPasskeys(
    token: string,
  ): Promise<RestApiResult<{ readonly passkeys: readonly PasskeySummary[] }>> {
    return this.request("GET", "/api/auth/passkey/list", { token });
  }

  getRegistrationOptions(token: string): Promise<
    RestApiResult<{
      readonly challengeId: string;
      readonly options: PublicKeyCredentialCreationOptionsJSON;
    }>
  > {
    return this.request("POST", "/api/auth/passkey/register/options", { token, body: {} });
  }

  verifyRegistration(
    token: string,
    params: {
      readonly challengeId: string;
      readonly response: RegistrationResponseJSON;
      readonly label?: string;
    },
  ): Promise<RestApiResult<{ readonly ok: true; readonly passkey: PasskeySummary }>> {
    return this.request("POST", "/api/auth/passkey/register/verify", {
      token,
      body: params,
    });
  }

  deletePasskey(token: string, id: string): Promise<RestApiResult<{ readonly ok: boolean }>> {
    return this.request("DELETE", `/api/auth/passkey/${encodeURIComponent(id)}`, { token });
  }

  getAuthOptions(): Promise<
    RestApiResult<{
      readonly challengeId: string;
      readonly options: PublicKeyCredentialRequestOptionsJSON;
    }>
  > {
    return this.request("POST", "/api/auth/passkey/auth/options", { body: {} });
  }

  verifyAuth(params: {
    readonly challengeId: string;
    readonly response: AuthenticationResponseJSON;
    readonly role: PasskeyLoginRole;
  }): Promise<
    RestApiResult<{ readonly ok: true; readonly token: string; readonly role: SessionRole }>
  > {
    return this.request("POST", "/api/auth/passkey/auth/verify", { body: params });
  }

  startQrLogin(role: PasskeyLoginRole): Promise<RestApiResult<PasskeyQrStartResponse>> {
    return this.request("POST", "/api/auth/passkey/qr/start", { body: { role } });
  }

  pollQrStatus(
    challengeId: string,
    pollSecret: string,
  ): Promise<RestApiResult<PasskeyQrStatusResponse>> {
    return this.request(
      "GET",
      `/api/auth/passkey/qr/status?id=${encodeURIComponent(challengeId)}`,
      { extraHeaders: { "x-poll-secret": pollSecret } },
    );
  }

  getQrAuthOptions(challengeId: string): Promise<
    RestApiResult<{
      readonly options: PublicKeyCredentialRequestOptionsJSON;
      readonly role: PasskeyLoginRole;
      readonly expiresAtMs: number;
    }>
  > {
    return this.request("POST", "/api/auth/passkey/qr/options", { body: { challengeId } });
  }

  verifyQrApproval(params: {
    readonly challengeId: string;
    readonly response: AuthenticationResponseJSON;
  }): Promise<RestApiResult<{ readonly ok: true; readonly role: PasskeyLoginRole }>> {
    return this.request("POST", "/api/auth/passkey/qr/verify", { body: params });
  }

  private async request<T>(
    method: string,
    path: string,
    options?: {
      readonly token?: string;
      readonly body?: unknown;
      readonly extraHeaders?: Readonly<Record<string, string>>;
    },
  ): Promise<RestApiResult<T>> {
    const headers: Record<string, string> = {
      Accept: "application/json",
      ...(options?.extraHeaders ?? {}),
    };
    let serializedBody: string | undefined;
    if (options?.body !== undefined) {
      headers["Content-Type"] = "application/json";
      serializedBody = JSON.stringify(options.body);
    }
    if (options?.token !== undefined && options.token.length > 0) {
      headers.Authorization = `Bearer ${options.token}`;
    }

    let response: Response;
    try {
      response = await this.fetchImpl(`${this.baseUrl}${path}`, {
        method,
        headers,
        ...(serializedBody !== undefined ? { body: serializedBody } : {}),
      });
    } catch (error) {
      return {
        ok: false,
        status: 0,
        error: error instanceof Error ? error.message : "Network error",
        code: "NETWORK_ERROR",
      };
    }

    let rawText = "";
    try {
      rawText = await response.text();
    } catch {
      return {
        ok: false,
        status: response.status,
        error: `HTTP ${response.status}`,
        code: "READ_ERROR",
      };
    }

    let parsed: unknown;
    if (rawText.length > 0) {
      try {
        parsed = JSON.parse(rawText) as unknown;
      } catch {
        parsed = undefined;
      }
    }

    if (response.ok) {
      if (parsed === undefined) {
        return {
          ok: false,
          status: response.status,
          error: "Invalid JSON response",
          code: "INVALID_JSON",
        };
      }
      return { ok: true, status: response.status, data: parsed as T };
    }

    const record = isRecord(parsed) ? parsed : null;
    const error =
      record !== null && typeof record.error === "string" && record.error.length > 0
        ? record.error
        : `HTTP ${response.status}`;
    const code =
      record !== null && typeof record.code === "string" && record.code.length > 0
        ? record.code
        : undefined;
    return {
      ok: false,
      status: response.status,
      error,
      ...(code !== undefined ? { code } : {}),
      ...(parsed !== undefined ? { data: parsed as T } : {}),
    };
  }
}
