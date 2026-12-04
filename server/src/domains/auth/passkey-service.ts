import crypto from "node:crypto";
import {
  type AuthenticationResponseJSON,
  type AuthenticatorTransport,
  generateAuthenticationOptions,
  generateRegistrationOptions,
  type PublicKeyCredentialCreationOptionsJSON,
  type PublicKeyCredentialRequestOptionsJSON,
  type RegistrationResponseJSON,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from "@simplewebauthn/server";
import type {
  PasskeyQrStartResponse,
  PasskeyQrStatusResponse,
  PasskeySummary,
  SessionRole,
} from "@tesroid/shared";
import QRCode from "qrcode";
import type { AtomicJsonStore, Clock } from "../../infra/index.js";
import { AuthDomainError } from "./errors.js";
import type { AuthServicePort, TokenGenerator } from "./ports.js";

const REGISTRATION_CHALLENGE_TTL_MS = 5 * 60_000;
const DIRECT_AUTH_CHALLENGE_TTL_MS = 5 * 60_000;
const QR_SESSION_TTL_MS = 2 * 60_000;
const RP_NAME = "Tesroid";
const DEFAULT_USER_ID = new Uint8Array(Buffer.from("tesroid-owner", "utf8"));
const DEFAULT_USER_NAME = "owner@tesroid";

type PasskeyLoginRole = Extract<SessionRole, "PRIMARY" | "SECONDARY_STREAMING">;

export interface StoredPasskeyRecord {
  readonly id: string;
  readonly publicKey: string;
  readonly counter: number;
  readonly transports: readonly string[];
  readonly deviceType: string;
  readonly backedUp: boolean;
  readonly label: string;
  readonly createdAt: string;
  readonly lastUsedAt: string | null;
}

interface StoredPasskeyFile {
  readonly version: 1;
  readonly credentials: readonly StoredPasskeyRecord[];
}

interface PendingChallenge {
  readonly challenge: string;
  readonly rpId: string;
  readonly expiresAtMs: number;
}

interface PendingQrSession {
  readonly challengeId: string;
  readonly pollSecret: string;
  readonly role: PasskeyLoginRole;
  readonly expiresAtMs: number;
  webauthnChallenge: string | null;
  webauthnRpId: string | null;
  status: "PENDING" | "APPROVED";
  token: string | null;
}

export interface PasskeyServiceDeps {
  readonly clock: Clock;
  readonly store: AtomicJsonStore;
  readonly filePath: string;
  readonly tokenGenerator: TokenGenerator;
  readonly auth: AuthServicePort;
}

export interface PasskeyServicePort {
  load(): Promise<void>;
  hasPasskeys(): boolean;
  listPasskeys(): readonly PasskeySummary[];
  deletePasskey(id: string): Promise<boolean>;
  createRegistrationOptions(rpId: string): Promise<{
    readonly challengeId: string;
    readonly options: PublicKeyCredentialCreationOptionsJSON;
  }>;
  verifyRegistration(params: {
    readonly challengeId: string;
    readonly response: RegistrationResponseJSON;
    readonly expectedOrigin: string;
    readonly label?: string;
  }): Promise<PasskeySummary>;
  createAuthenticationOptions(rpId: string): Promise<{
    readonly challengeId: string;
    readonly options: PublicKeyCredentialRequestOptionsJSON;
  }>;
  verifyAuthentication(params: {
    readonly challengeId: string;
    readonly response: AuthenticationResponseJSON;
    readonly expectedOrigin: string;
    readonly role: PasskeyLoginRole;
  }): Promise<{ readonly token: string; readonly role: SessionRole }>;
  startQrSession(origin: string, role: PasskeyLoginRole): Promise<PasskeyQrStartResponse>;
  getQrStatus(challengeId: string, pollSecret: string): PasskeyQrStatusResponse;
  createQrAuthOptions(
    challengeId: string,
    rpId: string,
  ): Promise<{
    readonly options: PublicKeyCredentialRequestOptionsJSON;
    readonly role: PasskeyLoginRole;
    readonly expiresAtMs: number;
  }>;
  verifyQrApproval(params: {
    readonly challengeId: string;
    readonly response: AuthenticationResponseJSON;
    readonly expectedOrigin: string;
  }): Promise<{ readonly ok: true; readonly role: PasskeyLoginRole }>;
}

function toBase64Url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64url");
}

function fromBase64Url(encoded: string): Uint8Array<ArrayBuffer> {
  const buf = Buffer.from(encoded, "base64url");
  const out = new Uint8Array(new ArrayBuffer(buf.byteLength));
  out.set(buf);
  return out;
}

function toSummary(record: StoredPasskeyRecord): PasskeySummary {
  return {
    id: record.id,
    label: record.label,
    createdAt: record.createdAt,
    lastUsedAt: record.lastUsedAt,
    deviceType: record.deviceType,
    backedUp: record.backedUp,
  };
}

function sanitizeLabel(label: string | undefined): string {
  const trimmed = (label ?? "").trim();
  if (trimmed.length === 0) {
    return "Passkey";
  }
  return trimmed.slice(0, 64);
}

function constantTimeEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) {
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

export class PasskeyService implements PasskeyServicePort {
  private readonly deps: PasskeyServiceDeps;
  private credentials: StoredPasskeyRecord[] = [];
  private readonly regChallenges = new Map<string, PendingChallenge>();
  private readonly authChallenges = new Map<string, PendingChallenge>();
  private readonly qrSessions = new Map<string, PendingQrSession>();

  constructor(deps: PasskeyServiceDeps) {
    this.deps = deps;
  }

  async load(): Promise<void> {
    const raw = await this.deps.store.readJson<StoredPasskeyFile>(this.deps.filePath);
    if (raw === null || !Array.isArray(raw.credentials)) {
      this.credentials = [];
      return;
    }
    this.credentials = raw.credentials.filter(
      (item): item is StoredPasskeyRecord =>
        typeof item === "object" &&
        item !== null &&
        typeof item.id === "string" &&
        typeof item.publicKey === "string" &&
        typeof item.counter === "number",
    );
  }

  hasPasskeys(): boolean {
    return this.credentials.length > 0;
  }

  listPasskeys(): readonly PasskeySummary[] {
    return this.credentials.map(toSummary);
  }

  async deletePasskey(id: string): Promise<boolean> {
    const index = this.credentials.findIndex((c) => c.id === id);
    if (index === -1) {
      return false;
    }
    this.credentials.splice(index, 1);
    await this.persist();
    return true;
  }

  async createRegistrationOptions(rpId: string): Promise<{
    readonly challengeId: string;
    readonly options: PublicKeyCredentialCreationOptionsJSON;
  }> {
    this.pruneExpired();
    const options = await generateRegistrationOptions({
      rpName: RP_NAME,
      rpID: rpId,
      userID: DEFAULT_USER_ID,
      userName: DEFAULT_USER_NAME,
      userDisplayName: "Tesroid Owner",
      attestationType: "none",
      excludeCredentials: this.credentials.map((cred) => ({
        id: cred.id,
        transports: cred.transports as AuthenticatorTransport[],
      })),
      authenticatorSelection: {
        residentKey: "preferred",
        userVerification: "required",
      },
    });

    const challengeId = this.deps.tokenGenerator.generateHexToken(16);
    this.regChallenges.set(challengeId, {
      challenge: options.challenge,
      rpId,
      expiresAtMs: this.deps.clock.nowMs() + REGISTRATION_CHALLENGE_TTL_MS,
    });

    return { challengeId, options };
  }

  async verifyRegistration(params: {
    readonly challengeId: string;
    readonly response: RegistrationResponseJSON;
    readonly expectedOrigin: string;
    readonly label?: string;
  }): Promise<PasskeySummary> {
    this.pruneExpired();
    const pending = this.regChallenges.get(params.challengeId);
    if (pending === undefined) {
      throw new AuthDomainError(
        "PASSKEY_CHALLENGE_EXPIRED",
        "Registration challenge expired or not found",
        400,
      );
    }
    this.regChallenges.delete(params.challengeId);

    let verification: Awaited<ReturnType<typeof verifyRegistrationResponse>>;
    try {
      verification = await verifyRegistrationResponse({
        response: params.response,
        expectedChallenge: pending.challenge,
        expectedOrigin: params.expectedOrigin,
        expectedRPID: pending.rpId,
        requireUserVerification: true,
      });
    } catch (error) {
      throw new AuthDomainError(
        "PASSKEY_VERIFY_FAILED",
        error instanceof Error ? error.message : "Passkey registration verification failed",
        400,
      );
    }

    if (!verification.verified || verification.registrationInfo === undefined) {
      throw new AuthDomainError(
        "PASSKEY_VERIFY_FAILED",
        "Passkey registration could not be verified",
        400,
      );
    }

    const { credential, credentialDeviceType, credentialBackedUp } = verification.registrationInfo;
    const nowIso = new Date(this.deps.clock.nowMs()).toISOString();
    const record: StoredPasskeyRecord = {
      id: credential.id,
      publicKey: toBase64Url(credential.publicKey),
      counter: credential.counter,
      transports: credential.transports ?? [],
      deviceType: credentialDeviceType,
      backedUp: credentialBackedUp,
      label: sanitizeLabel(params.label),
      createdAt: nowIso,
      lastUsedAt: null,
    };

    const existingIndex = this.credentials.findIndex((c) => c.id === record.id);
    if (existingIndex >= 0) {
      this.credentials[existingIndex] = record;
    } else {
      this.credentials.push(record);
    }
    await this.persist();
    return toSummary(record);
  }

  async createAuthenticationOptions(rpId: string): Promise<{
    readonly challengeId: string;
    readonly options: PublicKeyCredentialRequestOptionsJSON;
  }> {
    this.assertNotLocked();
    this.pruneExpired();
    if (this.credentials.length === 0) {
      throw new AuthDomainError("PASSKEY_NOT_REGISTERED", "No passkeys are registered", 404);
    }

    const options = await generateAuthenticationOptions({
      rpID: rpId,
      userVerification: "required",
      allowCredentials: this.credentials.map((cred) => ({
        id: cred.id,
        transports: cred.transports as AuthenticatorTransport[],
      })),
    });

    const challengeId = this.deps.tokenGenerator.generateHexToken(16);
    this.authChallenges.set(challengeId, {
      challenge: options.challenge,
      rpId,
      expiresAtMs: this.deps.clock.nowMs() + DIRECT_AUTH_CHALLENGE_TTL_MS,
    });

    return { challengeId, options };
  }

  async verifyAuthentication(params: {
    readonly challengeId: string;
    readonly response: AuthenticationResponseJSON;
    readonly expectedOrigin: string;
    readonly role: PasskeyLoginRole;
  }): Promise<{ readonly token: string; readonly role: SessionRole }> {
    this.assertNotLocked();
    this.pruneExpired();
    const pending = this.authChallenges.get(params.challengeId);
    if (pending === undefined) {
      throw new AuthDomainError(
        "PASSKEY_CHALLENGE_EXPIRED",
        "Authentication challenge expired or not found",
        400,
      );
    }
    this.authChallenges.delete(params.challengeId);

    await this.verifyAssertion(
      params.response,
      pending.challenge,
      pending.rpId,
      params.expectedOrigin,
    );

    await this.deps.auth.resetLockout();
    const issued = this.deps.auth.issueToken(params.role);
    return { token: issued.token, role: issued.role };
  }

  async startQrSession(origin: string, role: PasskeyLoginRole): Promise<PasskeyQrStartResponse> {
    this.assertNotLocked();
    this.pruneExpired();
    if (this.credentials.length === 0) {
      throw new AuthDomainError("PASSKEY_NOT_REGISTERED", "No passkeys are registered", 404);
    }

    const challengeId = this.deps.tokenGenerator.generateHexToken(24);
    const pollSecret = this.deps.tokenGenerator.generateHexToken(24);
    const expiresAtMs = this.deps.clock.nowMs() + QR_SESSION_TTL_MS;
    const normalizedOrigin = origin.replace(/\/+$/, "");
    const approveUrl = `${normalizedOrigin}/?passkey_approve=${encodeURIComponent(challengeId)}`;
    const qrDataUrl = await QRCode.toDataURL(approveUrl, {
      width: 280,
      margin: 2,
      errorCorrectionLevel: "M",
    });

    this.qrSessions.set(challengeId, {
      challengeId,
      pollSecret,
      role,
      expiresAtMs,
      webauthnChallenge: null,
      webauthnRpId: null,
      status: "PENDING",
      token: null,
    });

    return {
      challengeId,
      pollSecret,
      approveUrl,
      qrDataUrl,
      expiresAtMs,
      role,
    };
  }

  getQrStatus(challengeId: string, pollSecret: string): PasskeyQrStatusResponse {
    this.pruneExpired();
    const session = this.qrSessions.get(challengeId);
    if (session === undefined || !constantTimeEqual(session.pollSecret, pollSecret)) {
      return { status: "EXPIRED" };
    }
    if (session.status === "APPROVED" && session.token !== null) {
      const token = session.token;
      const role = session.role;
      this.qrSessions.delete(challengeId);
      return { status: "APPROVED", token, role };
    }
    return { status: "PENDING", expiresAtMs: session.expiresAtMs };
  }

  async createQrAuthOptions(
    challengeId: string,
    rpId: string,
  ): Promise<{
    readonly options: PublicKeyCredentialRequestOptionsJSON;
    readonly role: PasskeyLoginRole;
    readonly expiresAtMs: number;
  }> {
    this.assertNotLocked();
    this.pruneExpired();
    const session = this.qrSessions.get(challengeId);
    if (session === undefined || session.status !== "PENDING") {
      throw new AuthDomainError("QR_SESSION_EXPIRED", "QR login session expired or not found", 404);
    }
    if (this.credentials.length === 0) {
      throw new AuthDomainError("PASSKEY_NOT_REGISTERED", "No passkeys are registered", 404);
    }

    const options = await generateAuthenticationOptions({
      rpID: rpId,
      userVerification: "required",
      allowCredentials: this.credentials.map((cred) => ({
        id: cred.id,
        transports: cred.transports as AuthenticatorTransport[],
      })),
    });

    session.webauthnChallenge = options.challenge;
    session.webauthnRpId = rpId;

    return {
      options,
      role: session.role,
      expiresAtMs: session.expiresAtMs,
    };
  }

  async verifyQrApproval(params: {
    readonly challengeId: string;
    readonly response: AuthenticationResponseJSON;
    readonly expectedOrigin: string;
  }): Promise<{ readonly ok: true; readonly role: PasskeyLoginRole }> {
    this.assertNotLocked();
    this.pruneExpired();
    const session = this.qrSessions.get(params.challengeId);
    if (
      session === undefined ||
      session.status !== "PENDING" ||
      session.webauthnChallenge === null ||
      session.webauthnRpId === null
    ) {
      throw new AuthDomainError("QR_SESSION_EXPIRED", "QR login session expired or not found", 404);
    }

    const expectedChallenge = session.webauthnChallenge;
    const expectedRpId = session.webauthnRpId;
    session.webauthnChallenge = null;

    await this.verifyAssertion(
      params.response,
      expectedChallenge,
      expectedRpId,
      params.expectedOrigin,
    );

    await this.deps.auth.resetLockout();
    const issued = this.deps.auth.issueToken(session.role);
    session.status = "APPROVED";
    session.token = issued.token;
    return { ok: true, role: session.role };
  }

  private async verifyAssertion(
    response: AuthenticationResponseJSON,
    expectedChallenge: string,
    expectedRPID: string,
    expectedOrigin: string,
  ): Promise<void> {
    const credIndex = this.credentials.findIndex((c) => c.id === response.id);
    if (credIndex === -1) {
      throw new AuthDomainError("PASSKEY_UNKNOWN", "Unknown passkey credential", 401);
    }
    const stored = this.credentials[credIndex];
    if (stored === undefined) {
      throw new AuthDomainError("PASSKEY_UNKNOWN", "Unknown passkey credential", 401);
    }

    let verification: Awaited<ReturnType<typeof verifyAuthenticationResponse>>;
    try {
      verification = await verifyAuthenticationResponse({
        response,
        expectedChallenge,
        expectedOrigin,
        expectedRPID,
        requireUserVerification: true,
        credential: {
          id: stored.id,
          publicKey: fromBase64Url(stored.publicKey),
          counter: stored.counter,
          transports: stored.transports as AuthenticatorTransport[],
        },
      });
    } catch (error) {
      throw new AuthDomainError(
        "PASSKEY_VERIFY_FAILED",
        error instanceof Error ? error.message : "Passkey authentication verification failed",
        401,
      );
    }

    if (!verification.verified) {
      throw new AuthDomainError("PASSKEY_VERIFY_FAILED", "Passkey authentication failed", 401);
    }

    this.credentials[credIndex] = {
      ...stored,
      counter: verification.authenticationInfo.newCounter,
      lastUsedAt: new Date(this.deps.clock.nowMs()).toISOString(),
    };
    await this.persist();
  }

  private assertNotLocked(): void {
    if (this.deps.auth.getLockoutStatus().isLocked) {
      throw new AuthDomainError(
        "LOCKED",
        "Authentication locked due to too many failed attempts",
        403,
      );
    }
  }

  private pruneExpired(): void {
    const nowMs = this.deps.clock.nowMs();
    for (const [id, entry] of this.regChallenges) {
      if (nowMs >= entry.expiresAtMs) {
        this.regChallenges.delete(id);
      }
    }
    for (const [id, entry] of this.authChallenges) {
      if (nowMs >= entry.expiresAtMs) {
        this.authChallenges.delete(id);
      }
    }
    for (const [id, session] of this.qrSessions) {
      if (nowMs >= session.expiresAtMs) {
        this.qrSessions.delete(id);
      }
    }
  }

  private async persist(): Promise<void> {
    const payload: StoredPasskeyFile = {
      version: 1,
      credentials: this.credentials,
    };
    await this.deps.store.writeJsonAtomic(this.deps.filePath, payload);
  }
}
