// ServerCoordinator — app 配線層の薄い facade（docs/domain/streaming.md §1/§7 裁定 1〜4 準拠）。
// WS open / binary / close のハンドオーバ、REST/WS API 表面、跨ドメイン saga の呼出、
// dispose の固定順序 fan-out のみを持つ。遷移条件・占有率・pacing 判断は該当ドメインが所有し、
// 本 facade はセレクタ照会と Port 転送のみを行う（計画 002 Phase 5B）。
import type {
  HealthResponse,
  PowerActionResult,
  PublicAppSettings,
  SettingsUpdateInput,
  SetupRequestInput,
  SystemStatusResponse,
} from "@tesroid/shared";
import type { PasskeyServicePort } from "../domains/auth/passkey-service.js";
import type { AuthServicePort } from "../domains/auth/ports.js";
import type { BrowserControlPort } from "../domains/browser/ports.js";
import type { EncodedMediaPacket, EncoderControlPort } from "../domains/encoder/ports.js";
import type { MetricsServicePort, TelemetryServicePort } from "../domains/observability/ports.js";
import { StatsWindow } from "../domains/observability/stats-window.js";
import type { PowerControllerPort } from "../domains/power/ports.js";
import type {
  SessionConnectionId,
  SessionServicePort,
  SessionTransportPort,
} from "../domains/session/ports.js";
import type { SettingsRepository } from "../domains/settings/ports.js";
import type { StreamingControlPort, StreamingLifecyclePort } from "../domains/streaming/ports.js";
import type { Clock, ServerEnvConfig, StructuredLogger } from "../infra/index.js";
import { ResizeController } from "./coordinator-resize.js";
import { AppSagas } from "./coordinator-saga.js";
import { SettingsHandlers } from "./coordinator-settings-handlers.js";
import { WsHandlers } from "./coordinator-ws-handlers.js";

export interface CoordinatorDeps {
  readonly clock: Clock;
  readonly env: ServerEnvConfig;
  readonly settings: SettingsRepository;
  readonly auth: AuthServicePort;
  readonly passkey?: PasskeyServicePort;
  readonly session: SessionServicePort;
  readonly browser: BrowserControlPort;
  readonly encoder: EncoderControlPort;
  readonly streaming: StreamingControlPort;
  readonly power: PowerControllerPort;
  readonly metrics: MetricsServicePort;
  readonly telemetry: TelemetryServicePort;
  readonly logger: StructuredLogger;
}

export class ServerCoordinator implements StreamingLifecyclePort {
  private readonly deps: CoordinatorDeps;
  private readonly startedAtMonotonicMs: number;
  // この経路は PowerService の直列化キューを介さないため、単一実行ガードがなければ
  // エンコーダ停止/起動が並行インターリーブし streamEpoch が二重進行する。
  private inFlightInteractiveReset: Promise<void> | null = null;

  private readonly stats: StatsWindow;
  private readonly resize: ResizeController;
  private readonly saga: AppSagas;
  private readonly settingsHandlers: SettingsHandlers;
  private readonly ws: WsHandlers;

  // Spec: docs/architecture.md#1.2
  constructor(deps: CoordinatorDeps) {
    this.deps = deps;
    this.startedAtMonotonicMs = deps.clock.monotonicMs();

    this.saga = new AppSagas(deps);
    this.resize = new ResizeController(deps);
    this.stats = new StatsWindow(deps);
    this.settingsHandlers = new SettingsHandlers({
      settings: deps.settings,
      auth: deps.auth,
      browser: deps.browser,
      encoder: deps.encoder,
      realignToMaxSize: (maxSize) => this.resize.realignToMaxSize(maxSize),
    });
    this.ws = new WsHandlers({
      clock: deps.clock,
      settings: deps.settings,
      session: deps.session,
      browser: deps.browser,
      streaming: deps.streaming,
      power: deps.power,
      telemetry: deps.telemetry,
      logger: deps.logger,
      recordViewport: (width, height, dprX100) =>
        this.resize.recordRawViewport(width, height, dprX100),
      alignViewport: (width, height, dprX100, maxSize) =>
        this.resize.alignReported(width, height, dprX100, maxSize),
      scheduleResize: (aligned) => this.resize.schedule(aligned),
      resetDualEncoderPipeline: () => this.saga.resetDualEncoderPipeline(),
      recordMetricsSample: (sample) => deps.metrics.recordSample(sample),
      getCurrentEpoch: () => deps.encoder.getCurrentEpoch(),
      reemitCachedAudioConfig: () => deps.encoder.reemitCachedAudioConfig(),
    });
  }

  // Spec: docs/specs/01-auth-security.md#2.2
  async initialize(): Promise<void> {
    await this.deps.auth.assertNotLockedAtStartup();
    await this.deps.settings.load();
    await this.deps.passkey?.load();
    await this.deps.telemetry.initialize();
    this.deps.auth.startTokenSweep();
    this.stats.start();
  }

  // Spec: docs/specs/01-auth-security.md#2.1
  getSystemStatus(): SystemStatusResponse {
    const currentSettings = this.deps.settings.getCurrent();
    const lockout = this.deps.auth.getLockoutStatus();
    return {
      isSetupCompleted: currentSettings.isSetupCompleted,
      hasActiveSession: this.deps.session.hasActivePrimaryOrActing(),
      powerState: this.deps.power.getStatus().state,
      consecutiveFailures: lockout.consecutiveFailures,
      isLocked: lockout.isLocked,
      remainingAttempts: lockout.remainingAttempts,
      locale: this.deps.env.locale,
      hasPasskeys: this.deps.passkey?.hasPasskeys() ?? false,
    };
  }

  // Spec: docs/specs/01-auth-security.md#2.3
  completeSetup(input: SetupRequestInput): Promise<PublicAppSettings> {
    return this.settingsHandlers.completeSetup(input);
  }

  // Spec: docs/specs/01-auth-security.md#2.1
  updateSettings(patch: SettingsUpdateInput): Promise<PublicAppSettings> {
    return this.settingsHandlers.updateSettings(patch);
  }

  // Spec: docs/specs/03-streaming-transport.md#2.4
  // 裁定 2: single-flight 層は廃止。重複要求の単一化は `PowerService.enqueue()` の直列化が唯一所有する。
  requestBufferHold(): Promise<void> {
    return this.deps.power.enterBufferHold().then(() => undefined);
  }

  // Spec: docs/specs/03-streaming-transport.md#2.4
  requestExitBufferHold(
    reason: "DRAINED" | "INTERACTION" | "LIVE_FALLBACK",
    atMs?: number,
  ): Promise<void> {
    return this.deps.power.exitBufferHold(reason, atMs).then(() => undefined);
  }

  // Spec: docs/specs/03-streaming-transport.md#2.2
  requestInteractiveEpochReset(atMs: number): Promise<void> {
    if (this.inFlightInteractiveReset !== null) {
      return this.inFlightInteractiveReset;
    }
    const run = (async () => {
      const newEpoch = await this.saga.resetDualEncoderPipeline();
      this.deps.streaming.completeInteractiveEpochReset(atMs, newEpoch);
      this.deps.encoder.reemitCachedAudioConfig();
    })().finally(() => {
      if (this.inFlightInteractiveReset === run) {
        this.inFlightInteractiveReset = null;
      }
    });
    this.inFlightInteractiveReset = run;
    return run;
  }

  // Spec: docs/specs/03-streaming-transport.md#2.5
  resetStream(): Promise<PowerActionResult> {
    return this.saga.resetStream();
  }

  // Spec: docs/specs/03-streaming-transport.md#2.1
  handleWsOpen(transport: SessionTransportPort): void {
    this.ws.handleOpen(transport);
  }

  // Spec: docs/specs/03-streaming-transport.md#2.1
  handleWsBinaryMessage(connectionId: SessionConnectionId, payload: Uint8Array): Promise<void> {
    return this.ws.handleBinaryMessage(connectionId, payload);
  }

  // Spec: docs/specs/02-session-multidisplay.md#2.3
  handleWsClose(connectionId: SessionConnectionId, closeCode: number): void {
    this.ws.handleClose(connectionId, closeCode);
  }

  // Spec: docs/specs/08-observability.md#2.1
  recordEncodedPacket(packet: EncodedMediaPacket): void {
    this.stats.record(packet);
  }

  // Spec: docs/specs/08-observability.md#2.1
  getHealthStatus(): HealthResponse {
    const powerState = this.deps.power.getStatus().state;
    const uptimeSec = Math.max(
      0,
      Math.floor((this.deps.clock.monotonicMs() - this.startedAtMonotonicMs) / 1_000),
    );
    return {
      ok: powerState !== "ERROR",
      uptimeSec,
      timestamp: new Date(this.deps.clock.nowMs()).toISOString(),
      powerState,
      encoder: this.deps.encoder.getHealthStatus(),
      streaming: this.deps.streaming.getHealthSnapshot(),
    };
  }

  // Spec: docs/specs/10-power-lifecycle.md#2.4
  async dispose(): Promise<void> {
    // fan-out 順序は分割前実装と同一（resize timer → stats timer → auth sweep → power → streaming → transports）。
    this.resize.cancel();
    this.stats.stop();
    this.deps.auth.stopTokenSweep();
    this.deps.power.dispose();
    this.deps.streaming.dispose();
    this.ws.clearPendingTransports();
  }
}
