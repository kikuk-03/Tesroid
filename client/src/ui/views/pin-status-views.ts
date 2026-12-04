import { browserSupportsWebAuthn, startAuthentication } from "@simplewebauthn/browser";
import { AUTH_SECURITY_CONSTANTS, isValidPin, type SessionRole } from "@tesroid/shared";
import {
  type AppRoute,
  type AppState,
  type AppStore,
  PasskeyApiClient,
} from "../../state/index.js";
import { el, getDoc, touchButton } from "../dom.js";
import { showToast } from "../toast-view.js";

type PasskeyLoginRole = Extract<SessionRole, "PRIMARY" | "SECONDARY_STREAMING">;

interface QrLoginViewState {
  readonly status: "LOADING" | "PENDING" | "EXPIRED" | "ERROR";
  readonly role: PasskeyLoginRole;
  readonly challengeId?: string;
  readonly pollSecret?: string;
  readonly qrDataUrl?: string;
  readonly expiresAtMs?: number;
  readonly error?: string;
}

const QR_POLL_INTERVAL_MS = 1500;

export class PinAndStatusViews {
  private readonly store: AppStore;
  private readonly passkeyApi: PasskeyApiClient;
  private container: HTMLElement | null = null;
  private pinBuffer = "";
  private menuOpen = false;
  private localError: string | null = null;
  private lastRoute: AppRoute | null = null;
  private qrState: QrLoginViewState | null = null;
  private qrPollTimer: ReturnType<typeof globalThis.setInterval> | null = null;
  private qrPollInFlight = false;
  private directPasskeyBusy = false;

  // Spec: docs/specs/01-auth-security.md#2.2
  constructor(store: AppStore, passkeyApi = new PasskeyApiClient()) {
    this.store = store;
    this.passkeyApi = passkeyApi;
  }

  // Spec: docs/specs/02-session-multidisplay.md#2.2
  mount(container: HTMLElement): void {
    this.container = container;
    this.render(this.store.getState());
  }

  // Spec: docs/specs/02-session-multidisplay.md#2.2
  unmount(): void {
    this.clearQrState();
    if (this.container !== null) {
      this.container.replaceChildren();
    }
    this.container = null;
  }

  // Spec: docs/specs/01-auth-security.md#2.2
  render(state: AppState): void {
    if (this.container === null) {
      return;
    }

    if (state.route === "STREAMING" || state.route === "SETUP") {
      if (this.lastRoute !== state.route) {
        this.pinBuffer = "";
        this.menuOpen = false;
        this.localError = null;
        this.clearQrState();
      }
      this.lastRoute = state.route;
      this.container.replaceChildren();
      this.container.className = "";
      return;
    }

    if (this.lastRoute !== state.route) {
      if (state.route !== "PIN") {
        this.clearQrState();
      } else {
        this.pinBuffer = "";
        this.localError = null;
      }
    }
    this.lastRoute = state.route;

    const doc = getDoc(this.container);
    this.container.className = "screen-shell";

    switch (state.route) {
      case "CONNECTING":
        this.container.replaceChildren(
          el(
            doc,
            "section",
            { className: "screen-card", attrs: { "data-testid": "route-connecting" } },
            [
              el(doc, "h2", { text: "接続中..." }),
              el(doc, "p", { text: "サーバーへ接続しています。" }),
            ],
          ),
        );
        return;

      case "CONNECTION_ERROR":
        this.container.replaceChildren(
          el(
            doc,
            "section",
            { className: "screen-card", attrs: { "data-testid": "route-connection-error" } },
            [
              el(doc, "h2", { text: "接続エラー" }),
              el(doc, "p", {
                text: "サーバーに接続できません（ロックアウト停止中または起動中の可能性があります）",
              }),
              ...(state.errorBanner !== null
                ? [el(doc, "div", { className: "error-banner", text: state.errorBanner })]
                : []),
              el(doc, "div", { className: "row-actions" }, [
                touchButton(
                  doc,
                  "再試行",
                  () => {
                    void this.store.bootstrap();
                  },
                  { className: "btn btn--primary", attrs: { "data-action": "retry-bootstrap" } },
                ),
              ]),
            ],
          ),
        );
        return;

      case "LOCKED":
        this.container.replaceChildren(
          el(
            doc,
            "section",
            { className: "screen-card", attrs: { "data-testid": "route-locked" } },
            [
              el(doc, "h2", { text: "セキュリティロックアウト" }),
              el(doc, "p", {
                text: "PIN 認証の連続失敗回数が上限（10 回）に達したため、サーバーが保護停止しました。",
              }),
              el(doc, "p", {
                text: "解除するには管理者がサーバー永続ボリューム内の lockout.json を削除し、コンテナを再起動する必要があります。",
              }),
              ...(state.errorBanner !== null
                ? [el(doc, "div", { className: "error-banner", text: state.errorBanner })]
                : []),
            ],
          ),
        );
        return;

      case "SUPERSEDED_4000":
        this.container.replaceChildren(
          el(
            doc,
            "section",
            { className: "screen-card", attrs: { "data-testid": "route-superseded-4000" } },
            [
              el(doc, "h2", { text: "接続が引き継がれました" }),
              el(doc, "p", {
                text: "新しい接続（別タブまたは再接続）に引き継がれました。自動再接続は停止しています。",
              }),
              el(doc, "div", { className: "row-actions" }, [
                touchButton(
                  doc,
                  "再接続する",
                  () => {
                    this.store.reconnectFromSuperseded();
                  },
                  {
                    className: "btn btn--primary",
                    attrs: { "data-action": "reconnect-superseded" },
                  },
                ),
                touchButton(
                  doc,
                  "PIN 画面へ戻る",
                  () => {
                    this.store.returnToPin();
                  },
                  { className: "btn", attrs: { "data-action": "return-to-pin" } },
                ),
              ]),
            ],
          ),
        );
        return;

      case "CONFLICT_4009":
        this.container.replaceChildren(
          el(
            doc,
            "section",
            { className: "screen-card", attrs: { "data-testid": "route-conflict-4009" } },
            [
              el(doc, "h2", { text: "セッション競合エラー" }),
              el(doc, "p", {
                text:
                  state.lastCloseReason ??
                  "他の端末または新しいプライマリセッションが接続されたため、この接続は終了しました。",
              }),
              el(doc, "div", { className: "row-actions" }, [
                touchButton(
                  doc,
                  "PIN 画面へ戻る",
                  () => {
                    this.store.returnToPin();
                  },
                  { className: "btn btn--primary", attrs: { "data-action": "return-to-pin" } },
                ),
              ]),
            ],
          ),
        );
        return;

      case "PIN":
        this.renderPinScreen(doc, state);
        return;
    }
  }

  private renderPinScreen(doc: Document, state: AppState): void {
    const card = el(doc, "section", {
      className: "screen-card",
      attrs: { "data-testid": "route-pin" },
    });

    card.appendChild(
      el(doc, "div", { className: "screen-topbar" }, [
        el(doc, "strong", { text: "Tesroid PIN 認証" }),
        touchButton(
          doc,
          "メニュー",
          () => {
            this.menuOpen = !this.menuOpen;
            this.render(this.store.getState());
          },
          { className: "btn", attrs: { "data-action": "toggle-pin-menu" } },
        ),
      ]),
    );

    if (this.menuOpen) {
      card.appendChild(
        el(
          doc,
          "div",
          { className: "menu-popover", attrs: { "data-testid": "pin-menu-popover" } },
          [
            touchButton(
              doc,
              "ガイドを表示",
              () => {
                this.menuOpen = false;
                this.store.openModal({ kind: "onboarding_guide" });
              },
              { className: "btn", attrs: { "data-action": "open-guide-from-pin" } },
            ),
            touchButton(
              doc,
              "後席待機モードで接続",
              () => {
                this.menuOpen = false;
                this.submitPin("SECONDARY", true);
              },
              { className: "btn", attrs: { "data-action": "connect-rear-standby" } },
            ),
            // Spec: docs/specs/07-ui-hud-settings.md#2.4 (AC-08) — 規定桁数未満の入口は視覚的に無効化しトーストで理由を表示する。
            touchButton(
              doc,
              "設定・管理コンソール",
              () => {
                if (!isValidPin(this.pinBuffer)) {
                  showToast(doc, "設定コンソールは PIN を 4 桁以上入力してから開けます", "info");
                  return;
                }
                this.menuOpen = false;
                this.store.openSettingsWithAuthCheck(this.pinBuffer);
              },
              {
                className: isValidPin(this.pinBuffer) ? "btn" : "btn btn--disabled-look",
                attrs: { "data-action": "open-settings-from-pin" },
              },
            ),
          ],
        ),
      );
    }

    const isWarning =
      state.remainingPinAttempts < AUTH_SECURITY_CONSTANTS.warningRemainingThreshold;
    card.appendChild(
      el(doc, "div", {
        className: isWarning ? "attempts-badge attempts-badge--warn" : "attempts-badge",
        text: `${state.remainingPinAttempts} / ${AUTH_SECURITY_CONSTANTS.maxConsecutiveFailures}`,
        attrs: { "data-testid": "pin-attempts" },
      }),
    );

    const err = this.localError ?? state.errorBanner;
    if (err !== null) {
      card.appendChild(
        el(doc, "div", {
          className: "error-banner",
          text: err,
          attrs: { "data-testid": "pin-error" },
        }),
      );
    }

    if (this.qrState !== null) {
      this.renderQrLoginPanel(doc, card, this.qrState);
      this.container?.replaceChildren(card);
      return;
    }

    card.appendChild(
      el(doc, "div", {
        className: "pin-display",
        text: this.pinBuffer.length > 0 ? "●".repeat(this.pinBuffer.length) : "PIN を入力",
        attrs: { "data-testid": "pin-display" },
      }),
    );

    const keypad = el(doc, "div", {
      className: "keypad-grid",
      attrs: { "data-testid": "pin-keypad" },
    });
    const keys = ["1", "2", "3", "4", "5", "6", "7", "8", "9", "クリア", "0", "⌫"];
    for (const key of keys) {
      keypad.appendChild(
        touchButton(
          doc,
          key,
          () => {
            this.handleKeypadPress(key);
          },
          { className: "btn keypad-btn", attrs: { "data-pin-key": key } },
        ),
      );
    }
    card.appendChild(keypad);

    const actions = el(doc, "div", { className: "row-actions" });
    if (state.systemStatus?.hasActiveSession === true) {
      actions.appendChild(
        touchButton(
          doc,
          "メインとして接続",
          () => {
            this.submitPin("PRIMARY", false);
          },
          { className: "btn btn--primary", attrs: { "data-action": "login-primary" } },
        ),
      );
      actions.appendChild(
        touchButton(
          doc,
          "2 台目として接続",
          () => {
            this.submitPin("SECONDARY", false);
          },
          { className: "btn", attrs: { "data-action": "login-secondary" } },
        ),
      );
    } else {
      actions.appendChild(
        touchButton(
          doc,
          "接続",
          () => {
            this.submitPin("PRIMARY", false);
          },
          { className: "btn btn--primary", attrs: { "data-action": "login-primary" } },
        ),
      );
    }
    card.appendChild(actions);

    if (state.systemStatus?.hasPasskeys === true) {
      const passkeyRow = el(doc, "div", {
        className: "row-actions passkey-login-actions",
        attrs: { "data-testid": "pin-passkey-actions" },
      });
      passkeyRow.appendChild(
        touchButton(
          doc,
          "スマホのパスキー (QR)",
          () => {
            void this.startQrPasskeyLogin("PRIMARY");
          },
          { className: "btn", attrs: { "data-action": "login-passkey-qr" } },
        ),
      );
      if (browserSupportsWebAuthn()) {
        passkeyRow.appendChild(
          touchButton(
            doc,
            this.directPasskeyBusy ? "パスキー認証中..." : "この端末のパスキー",
            () => {
              if (!this.directPasskeyBusy) {
                void this.loginWithDevicePasskey("PRIMARY");
              }
            },
            {
              className: "btn",
              disabled: this.directPasskeyBusy,
              attrs: { "data-action": "login-passkey-device" },
            },
          ),
        );
      }
      card.appendChild(passkeyRow);
    }

    this.container?.replaceChildren(card);
  }

  private renderQrLoginPanel(doc: Document, card: HTMLElement, qr: QrLoginViewState): void {
    const panel = el(doc, "div", {
      className: "passkey-qr-panel",
      attrs: { "data-testid": "passkey-qr-panel" },
    });

    if (qr.status === "LOADING") {
      panel.appendChild(el(doc, "p", { text: "QR コードを生成しています..." }));
    } else if (qr.status === "PENDING" && qr.qrDataUrl !== undefined) {
      const remainingSec =
        qr.expiresAtMs !== undefined
          ? Math.max(0, Math.ceil((qr.expiresAtMs - Date.now()) / 1000))
          : 0;
      panel.appendChild(
        el(doc, "p", {
          text: "スマートフォンのカメラで QR コードを読み取り、パスキーで承認してください。",
        }),
      );
      const qrFrame = el(doc, "div", { className: "passkey-qr-frame" }, [
        el(doc, "img", {
          className: "passkey-qr-image",
          attrs: {
            src: qr.qrDataUrl,
            alt: "パスキーログイン用 QR コード",
            width: "240",
            height: "240",
            "data-testid": "passkey-qr-image",
          },
        }),
      ]);
      panel.appendChild(qrFrame);
      panel.appendChild(
        el(doc, "span", {
          className: "metric-label",
          text: `有効期限: 残り約 ${remainingSec} 秒`,
          attrs: { "data-testid": "passkey-qr-remaining" },
        }),
      );
    } else if (qr.status === "EXPIRED") {
      panel.appendChild(
        el(doc, "div", {
          className: "error-banner",
          text: "QR コードの有効期限が切れました。再生成してください。",
          attrs: { "data-testid": "passkey-qr-expired" },
        }),
      );
    } else if (qr.status === "ERROR") {
      panel.appendChild(
        el(doc, "div", {
          className: "error-banner",
          text: qr.error ?? "QR コードの生成に失敗しました。",
          attrs: { "data-testid": "passkey-qr-error" },
        }),
      );
    }

    const row = el(doc, "div", { className: "row-actions" }, [
      touchButton(
        doc,
        "QR を再生成",
        () => {
          void this.startQrPasskeyLogin(qr.role);
        },
        { className: "btn btn--primary", attrs: { "data-action": "retry-passkey-qr" } },
      ),
      touchButton(
        doc,
        "PIN 入力へ戻る",
        () => {
          this.clearQrState();
          this.render(this.store.getState());
        },
        { className: "btn", attrs: { "data-action": "cancel-passkey-qr" } },
      ),
    ]);
    panel.appendChild(row);
    card.appendChild(panel);
  }

  private clearQrState(): void {
    if (this.qrPollTimer !== null) {
      globalThis.clearInterval(this.qrPollTimer);
      this.qrPollTimer = null;
    }
    this.qrPollInFlight = false;
    this.qrState = null;
  }

  private async startQrPasskeyLogin(role: PasskeyLoginRole): Promise<void> {
    this.clearQrState();
    this.localError = null;
    this.qrState = { status: "LOADING", role };
    this.render(this.store.getState());

    const res = await this.passkeyApi.startQrLogin(role);
    if (this.qrState === null) {
      return;
    }
    if (!res.ok) {
      this.qrState = { status: "ERROR", role, error: res.error };
      this.render(this.store.getState());
      return;
    }

    this.qrState = {
      status: "PENDING",
      role: res.data.role,
      challengeId: res.data.challengeId,
      pollSecret: res.data.pollSecret,
      qrDataUrl: res.data.qrDataUrl,
      expiresAtMs: res.data.expiresAtMs,
    };
    this.render(this.store.getState());

    this.qrPollTimer = globalThis.setInterval(() => {
      void this.pollQrOnce();
    }, QR_POLL_INTERVAL_MS);
  }

  private async pollQrOnce(): Promise<void> {
    const current = this.qrState;
    if (
      current === null ||
      current.status !== "PENDING" ||
      current.challengeId === undefined ||
      current.pollSecret === undefined ||
      this.qrPollInFlight
    ) {
      return;
    }

    this.qrPollInFlight = true;
    const res = await this.passkeyApi.pollQrStatus(current.challengeId, current.pollSecret);
    this.qrPollInFlight = false;

    if (this.qrState?.challengeId !== current.challengeId) {
      return;
    }
    if (!res.ok) {
      return;
    }

    if (res.data.status === "APPROVED") {
      const { token, role } = res.data;
      this.clearQrState();
      this.store.loginWithToken(token, role);
      return;
    }
    if (res.data.status === "EXPIRED") {
      if (this.qrPollTimer !== null) {
        globalThis.clearInterval(this.qrPollTimer);
        this.qrPollTimer = null;
      }
      this.qrState = { status: "EXPIRED", role: current.role };
      this.render(this.store.getState());
      return;
    }
    this.render(this.store.getState());
  }

  private async loginWithDevicePasskey(role: PasskeyLoginRole): Promise<void> {
    this.directPasskeyBusy = true;
    this.localError = null;
    this.render(this.store.getState());

    const optRes = await this.passkeyApi.getAuthOptions();
    if (!optRes.ok) {
      this.directPasskeyBusy = false;
      this.localError = optRes.error;
      this.render(this.store.getState());
      return;
    }

    let assertion: Awaited<ReturnType<typeof startAuthentication>>;
    try {
      assertion = await startAuthentication({ optionsJSON: optRes.data.options });
    } catch (error) {
      this.directPasskeyBusy = false;
      this.localError =
        error instanceof Error && error.name === "NotAllowedError"
          ? "パスキー認証がキャンセルされました"
          : error instanceof Error
            ? `パスキー認証に失敗しました: ${error.message}`
            : "パスキー認証に失敗しました";
      this.render(this.store.getState());
      return;
    }

    const verifyRes = await this.passkeyApi.verifyAuth({
      challengeId: optRes.data.challengeId,
      response: assertion,
      role,
    });
    this.directPasskeyBusy = false;
    if (!verifyRes.ok) {
      this.localError = verifyRes.error;
      this.render(this.store.getState());
      return;
    }

    this.store.loginWithToken(verifyRes.data.token, verifyRes.data.role);
  }

  private handleKeypadPress(key: string): void {
    this.localError = null;
    if (key === "クリア") {
      this.pinBuffer = "";
    } else if (key === "⌫") {
      this.pinBuffer = this.pinBuffer.slice(0, -1);
    } else if (this.pinBuffer.length < 8) {
      this.pinBuffer += key;
    }
    this.render(this.store.getState());
  }

  private submitPin(mode: "PRIMARY" | "SECONDARY", preferStandby: boolean): void {
    if (!isValidPin(this.pinBuffer)) {
      this.localError = "PIN は 4〜8 桁の半角数字で入力してください";
      this.render(this.store.getState());
      return;
    }
    this.localError = null;
    const pin = this.pinBuffer;
    if (mode === "PRIMARY") {
      void this.store.loginPrimaryPin(pin);
    } else {
      void this.store.loginSecondaryPin(pin, preferStandby);
    }
  }
}
