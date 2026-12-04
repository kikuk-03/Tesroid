import type { FastifyRequest } from "fastify";
import { describe, expect, it } from "vitest";
import {
  AuthDomainError,
  AuthService,
  CryptoTokenGenerator,
  LockoutManager,
  PasskeyService,
  SessionTokenStore,
} from "../../src/domains/auth/index.js";
import { SettingsService } from "../../src/domains/settings/index.js";
import { resolveWebAuthnOriginAndRpId } from "../../src/interfaces/http/routes-passkey.js";
import { FakeAtomicJsonStore, FakeClock, FakeProcessExit } from "../helpers/fakes.js";

function createTestPasskeyEnv() {
  const clock = new FakeClock(1_700_000_000_000);
  const store = new FakeAtomicJsonStore();
  const tokenGenerator = new CryptoTokenGenerator();
  const settings = new SettingsService({ store, filePath: "/data/settings.json" });
  const tokenStore = new SessionTokenStore({ clock, tokenGenerator });
  const lockout = new LockoutManager({
    clock,
    store,
    filePath: "/data/lockout.json",
    processExit: new FakeProcessExit(),
  });
  const auth = new AuthService({
    clock,
    settings,
    passwordHasher: {
      hash: async (pin) => `hash:${pin}`,
      verify: async (pin, hash) => hash === `hash:${pin}`,
    },
    tokenStore,
    lockout,
  });
  const passkey = new PasskeyService({
    clock,
    store,
    filePath: "/data/passkeys.json",
    tokenGenerator,
    auth,
  });
  return { clock, store, auth, passkey };
}

async function seedStoredPasskey(store: FakeAtomicJsonStore, id = "cred-1"): Promise<void> {
  await store.writeJsonAtomic("/data/passkeys.json", {
    version: 1,
    credentials: [
      {
        id,
        publicKey: Buffer.from("dummy-public-key").toString("base64url"),
        counter: 0,
        transports: ["internal"],
        deviceType: "multiDevice",
        backedUp: true,
        label: "iPhone",
        createdAt: "2026-12-04T00:00:00.000Z",
        lastUsedAt: null,
      },
    ],
  });
}

describe("Unit: PasskeyService & QR login flow", () => {
  it("rejects QR login and authentication options when no passkeys are registered", async () => {
    const { passkey } = createTestPasskeyEnv();
    await passkey.load();

    expect(passkey.hasPasskeys()).toBe(false);
    expect(passkey.listPasskeys()).toEqual([]);

    await expect(passkey.startQrSession("https://tesroid.example.com", "PRIMARY")).rejects.toThrow(
      AuthDomainError,
    );
    await expect(passkey.createAuthenticationOptions("tesroid.example.com")).rejects.toThrow(
      AuthDomainError,
    );
  });

  it("loads stored passkeys, creates QR session with pollSecret protection, and expires after TTL", async () => {
    const { clock, store, passkey } = createTestPasskeyEnv();
    await seedStoredPasskey(store, "cred-abc");
    await passkey.load();

    expect(passkey.hasPasskeys()).toBe(true);
    expect(passkey.listPasskeys()).toHaveLength(1);
    expect(passkey.listPasskeys()[0]?.label).toBe("iPhone");

    const qr = await passkey.startQrSession("https://tesroid.example.com/", "PRIMARY");
    expect(qr.approveUrl).toBe(
      `https://tesroid.example.com/?passkey_approve=${encodeURIComponent(qr.challengeId)}`,
    );
    expect(qr.qrDataUrl.startsWith("data:image/png;base64,")).toBe(true);
    expect(qr.role).toBe("PRIMARY");

    // Wrong pollSecret must not reveal session status
    expect(passkey.getQrStatus(qr.challengeId, "wrong-secret")).toEqual({ status: "EXPIRED" });

    // Correct pollSecret returns PENDING
    expect(passkey.getQrStatus(qr.challengeId, qr.pollSecret)).toEqual({
      status: "PENDING",
      expiresAtMs: qr.expiresAtMs,
    });

    // Mobile device can fetch WebAuthn options for this QR challenge
    const qrOpts = await passkey.createQrAuthOptions(qr.challengeId, "tesroid.example.com");
    expect(qrOpts.role).toBe("PRIMARY");
    expect(qrOpts.options.rpId).toBe("tesroid.example.com");
    expect(qrOpts.options.allowCredentials?.[0]?.id).toBe("cred-abc");

    // Advances past 2-minute TTL -> EXPIRED
    clock.advanceByMs(120_000);
    expect(passkey.getQrStatus(qr.challengeId, qr.pollSecret)).toEqual({ status: "EXPIRED" });
    await expect(
      passkey.createQrAuthOptions(qr.challengeId, "tesroid.example.com"),
    ).rejects.toThrow(AuthDomainError);
  });

  it("deletes registered passkeys and persists removal", async () => {
    const { store, passkey } = createTestPasskeyEnv();
    await seedStoredPasskey(store, "cred-del");
    await passkey.load();

    expect(await passkey.deletePasskey("missing-id")).toBe(false);
    expect(await passkey.deletePasskey("cred-del")).toBe(true);
    expect(passkey.hasPasskeys()).toBe(false);
    expect(passkey.listPasskeys()).toEqual([]);
  });

  it("generates registration options with rpId and excludeCredentials", async () => {
    const { store, passkey } = createTestPasskeyEnv();
    await seedStoredPasskey(store, "cred-existing");
    await passkey.load();

    const reg = await passkey.createRegistrationOptions("tesroid.example.com");
    expect(reg.challengeId.length).toBeGreaterThan(0);
    expect(reg.options.rp.id).toBe("tesroid.example.com");
    expect(reg.options.excludeCredentials?.map((c) => c.id)).toContain("cred-existing");
  });

  it("resolves WebAuthn origin and rpId from Origin and X-Forwarded headers", () => {
    const fromOrigin = resolveWebAuthnOriginAndRpId({
      headers: { origin: "https://car.example.com:8443" },
      protocol: "http",
    } as unknown as FastifyRequest);
    expect(fromOrigin).toEqual({
      origin: "https://car.example.com:8443",
      rpId: "car.example.com",
    });

    const fromForwarded = resolveWebAuthnOriginAndRpId({
      headers: {
        "x-forwarded-proto": "https",
        "x-forwarded-host": "tesroid.my-nas.net",
      },
      protocol: "http",
    } as unknown as FastifyRequest);
    expect(fromForwarded).toEqual({
      origin: "https://tesroid.my-nas.net",
      rpId: "tesroid.my-nas.net",
    });
  });
});
