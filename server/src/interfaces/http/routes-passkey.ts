import type { AuthenticationResponseJSON, RegistrationResponseJSON } from "@simplewebauthn/server";
import type { SessionRole } from "@tesroid/shared";
import type { FastifyInstance, FastifyRequest } from "fastify";
import type { AppContainer } from "../../app/index.js";
import { AuthDomainError } from "../../domains/auth/errors.js";
import { createRequireBearerHook } from "./auth-middleware.js";

type PasskeyLoginRole = Extract<SessionRole, "PRIMARY" | "SECONDARY_STREAMING">;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseLoginRole(raw: unknown): PasskeyLoginRole {
  if (raw === undefined || raw === "PRIMARY") {
    return "PRIMARY";
  }
  if (raw === "SECONDARY_STREAMING") {
    return "SECONDARY_STREAMING";
  }
  throw new AuthDomainError("INVALID_ROLE", "Invalid session role", 400);
}

function firstHeaderValue(value: string | readonly string[] | undefined): string | null {
  if (typeof value === "string") {
    const first = value.split(",")[0]?.trim() ?? "";
    return first.length > 0 ? first : null;
  }
  if (Array.isArray(value) && typeof value[0] === "string") {
    const first = value[0].split(",")[0]?.trim() ?? "";
    return first.length > 0 ? first : null;
  }
  return null;
}

export function resolveWebAuthnOriginAndRpId(request: FastifyRequest): {
  readonly origin: string;
  readonly rpId: string;
} {
  const envOrigin = process.env.PASSKEY_ORIGIN?.trim();
  const envRpId = process.env.PASSKEY_RP_ID?.trim();

  if (envOrigin !== undefined && envOrigin.length > 0) {
    try {
      const parsed = new URL(envOrigin);
      return {
        origin: parsed.origin,
        rpId: envRpId && envRpId.length > 0 ? envRpId : parsed.hostname,
      };
    } catch {
      throw new AuthDomainError("INVALID_ORIGIN", "Invalid PASSKEY_ORIGIN configuration", 500);
    }
  }

  const originHeader = firstHeaderValue(request.headers.origin);
  if (originHeader !== null) {
    try {
      const parsed = new URL(originHeader);
      if (parsed.protocol === "https:" || parsed.protocol === "http:") {
        return {
          origin: parsed.origin,
          rpId: envRpId && envRpId.length > 0 ? envRpId : parsed.hostname,
        };
      }
    } catch {
      // Fall through to host header derivation
    }
  }

  const forwardedProto = firstHeaderValue(request.headers["x-forwarded-proto"]);
  const forwardedHost = firstHeaderValue(request.headers["x-forwarded-host"]);
  const hostHeader = forwardedHost ?? firstHeaderValue(request.headers.host);
  if (hostHeader === null) {
    throw new AuthDomainError("INVALID_ORIGIN", "Unable to determine request origin", 400);
  }
  const proto =
    forwardedProto === "https" || forwardedProto === "http"
      ? forwardedProto
      : request.protocol === "https"
        ? "https"
        : "http";

  try {
    const parsed = new URL(`${proto}://${hostHeader}`);
    return {
      origin: parsed.origin,
      rpId: envRpId && envRpId.length > 0 ? envRpId : parsed.hostname,
    };
  } catch {
    throw new AuthDomainError("INVALID_ORIGIN", "Unable to parse request host", 400);
  }
}

export function registerPasskeyRoutes(app: FastifyInstance, container: AppContainer): void {
  const requireBearer = createRequireBearerHook(container.auth);

  // 登録済みパスキー一覧（Bearer 必須）
  app.get("/api/auth/passkey/list", { preHandler: requireBearer }, () => {
    return {
      passkeys: container.passkey.listPasskeys(),
    };
  });

  // パスキー登録オプション生成（Bearer 必須）
  app.post("/api/auth/passkey/register/options", { preHandler: requireBearer }, async (request) => {
    const { rpId } = resolveWebAuthnOriginAndRpId(request);
    return container.passkey.createRegistrationOptions(rpId);
  });

  // パスキー登録検証・保存（Bearer 必須）
  app.post("/api/auth/passkey/register/verify", { preHandler: requireBearer }, async (request) => {
    const body = isRecord(request.body) ? request.body : {};
    const challengeId = typeof body.challengeId === "string" ? body.challengeId : "";
    const label = typeof body.label === "string" ? body.label : undefined;
    if (challengeId.length === 0 || !isRecord(body.response)) {
      throw new AuthDomainError("INVALID_PAYLOAD", "challengeId and response are required", 400);
    }
    const { origin } = resolveWebAuthnOriginAndRpId(request);
    const passkey = await container.passkey.verifyRegistration({
      challengeId,
      response: body.response as unknown as RegistrationResponseJSON,
      expectedOrigin: origin,
      ...(label !== undefined ? { label } : {}),
    });
    return { ok: true, passkey };
  });

  // パスキー削除（Bearer 必須）
  app.delete<{ Params: { id: string } }>(
    "/api/auth/passkey/:id",
    { preHandler: requireBearer },
    async (request, reply) => {
      const deleted = await container.passkey.deletePasskey(request.params.id);
      if (!deleted) {
        return reply.code(404).send({
          ok: false,
          code: "PASSKEY_NOT_FOUND",
          error: "Passkey not found",
        });
      }
      return { ok: true };
    },
  );

  // 直接パスキーログイン（スマホ/PC 自身のブラウザから直接ログイン）
  app.post("/api/auth/passkey/auth/options", async (request) => {
    const { rpId } = resolveWebAuthnOriginAndRpId(request);
    return container.passkey.createAuthenticationOptions(rpId);
  });

  app.post("/api/auth/passkey/auth/verify", async (request) => {
    const body = isRecord(request.body) ? request.body : {};
    const challengeId = typeof body.challengeId === "string" ? body.challengeId : "";
    const role = parseLoginRole(body.role);
    if (challengeId.length === 0 || !isRecord(body.response)) {
      throw new AuthDomainError("INVALID_PAYLOAD", "challengeId and response are required", 400);
    }
    const { origin } = resolveWebAuthnOriginAndRpId(request);
    const result = await container.passkey.verifyAuthentication({
      challengeId,
      response: body.response as unknown as AuthenticationResponseJSON,
      expectedOrigin: origin,
      role,
    });
    return { ok: true, token: result.token, role: result.role };
  });

  // テスラ車載側：QR ログインセッション開始
  app.post("/api/auth/passkey/qr/start", async (request) => {
    const body = isRecord(request.body) ? request.body : {};
    const role = parseLoginRole(body.role);
    const { origin } = resolveWebAuthnOriginAndRpId(request);
    return container.passkey.startQrSession(origin, role);
  });

  // テスラ車載側：QR 承認ステータス確認（x-poll-secret ヘッダーで開始端末のみトークン受領可）
  app.get<{ Querystring: { id?: string } }>("/api/auth/passkey/qr/status", (request) => {
    const challengeId = typeof request.query.id === "string" ? request.query.id : "";
    const pollSecret = firstHeaderValue(request.headers["x-poll-secret"]) ?? "";
    if (challengeId.length === 0 || pollSecret.length === 0) {
      return { status: "EXPIRED" as const };
    }
    return container.passkey.getQrStatus(challengeId, pollSecret);
  });

  // スマホ側：QR 承認用 WebAuthn オプション取得
  app.post("/api/auth/passkey/qr/options", async (request) => {
    const body = isRecord(request.body) ? request.body : {};
    const challengeId = typeof body.challengeId === "string" ? body.challengeId : "";
    if (challengeId.length === 0) {
      throw new AuthDomainError("INVALID_PAYLOAD", "challengeId is required", 400);
    }
    const { rpId } = resolveWebAuthnOriginAndRpId(request);
    return container.passkey.createQrAuthOptions(challengeId, rpId);
  });

  // スマホ側：QR 承認の WebAuthn 検証 → テスラ側セッションへトークン付与
  app.post("/api/auth/passkey/qr/verify", async (request) => {
    const body = isRecord(request.body) ? request.body : {};
    const challengeId = typeof body.challengeId === "string" ? body.challengeId : "";
    if (challengeId.length === 0 || !isRecord(body.response)) {
      throw new AuthDomainError("INVALID_PAYLOAD", "challengeId and response are required", 400);
    }
    const { origin } = resolveWebAuthnOriginAndRpId(request);
    return container.passkey.verifyQrApproval({
      challengeId,
      response: body.response as unknown as AuthenticationResponseJSON,
      expectedOrigin: origin,
    });
  });
}
