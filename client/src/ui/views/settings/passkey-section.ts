import { browserSupportsWebAuthn, startRegistration } from "@simplewebauthn/browser";
import type { PasskeySummary } from "@tesroid/shared";
import { type AppStore, PasskeyApiClient } from "../../../state/index.js";
import { el, touchButton } from "../../dom.js";

export interface PasskeySectionState {
  loaded: boolean;
  loading: boolean;
  busy: boolean;
  items: readonly PasskeySummary[];
  labelDraft: string;
  error: string | null;
  status: string | null;
}

export function createPasskeySectionState(): PasskeySectionState {
  return {
    loaded: false,
    loading: false,
    busy: false,
    items: [],
    labelDraft: "",
    error: null,
    status: null,
  };
}

export function resetPasskeySectionState(sec: PasskeySectionState): void {
  sec.loaded = false;
  sec.loading = false;
  sec.busy = false;
  sec.items = [];
  sec.labelDraft = "";
  sec.error = null;
  sec.status = null;
}

const defaultApi = new PasskeyApiClient();

function formatDate(iso: string | null): string {
  if (iso === null) {
    return "未使用";
  }
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) {
    return iso;
  }
  return d.toLocaleString("ja-JP", {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function renderPasskeySection(
  doc: Document,
  store: AppStore,
  sec: PasskeySectionState,
  rerender: () => void,
  api: PasskeyApiClient = defaultApi,
): HTMLElement {
  const token = store.getAuthToken();

  if (!sec.loaded && !sec.loading && token !== null) {
    sec.loading = true;
    void api.listPasskeys(token).then((res) => {
      sec.loading = false;
      sec.loaded = true;
      if (res.ok) {
        sec.items = res.data.passkeys;
        sec.error = null;
      } else {
        sec.error = res.error;
      }
      rerender();
    });
  }

  const wrapper = el(doc, "div", {
    className: "form-field passkey-section",
    attrs: { "data-testid": "settings-passkey-section" },
  });

  wrapper.appendChild(el(doc, "strong", { text: "パスキー認証（スマホ QR ログイン）" }));
  wrapper.appendChild(
    el(doc, "span", {
      className: "metric-label",
      text: "スマートフォン等でパスキーを登録すると、テスラ車載画面の QR コードをスマホで読み取って PIN 入力なしでログインできます（PIN 認証もそのまま併用可能）。",
    }),
  );

  if (sec.error !== null) {
    wrapper.appendChild(
      el(doc, "div", {
        className: "error-banner",
        text: sec.error,
        attrs: { "data-testid": "settings-passkey-error" },
      }),
    );
  }
  if (sec.status !== null) {
    wrapper.appendChild(
      el(doc, "div", {
        className: "success-banner",
        text: sec.status,
        attrs: { "data-testid": "settings-passkey-status" },
      }),
    );
  }

  if (sec.loading) {
    wrapper.appendChild(el(doc, "span", { className: "metric-label", text: "読み込み中..." }));
  } else if (sec.items.length === 0) {
    wrapper.appendChild(
      el(doc, "span", {
        className: "metric-label",
        text: "登録済みパスキーはありません。",
        attrs: { "data-testid": "settings-passkey-empty" },
      }),
    );
  } else {
    const list = el(doc, "div", {
      className: "passkey-list",
      attrs: { "data-testid": "settings-passkey-list" },
    });
    for (const item of sec.items) {
      const row = el(doc, "div", { className: "passkey-item" }, [
        el(doc, "div", { className: "passkey-item__meta" }, [
          el(doc, "strong", { text: item.label }),
          el(doc, "span", {
            className: "metric-label",
            text: `登録: ${formatDate(item.createdAt)} / 最終利用: ${formatDate(item.lastUsedAt)}`,
          }),
        ]),
        touchButton(
          doc,
          "削除",
          () => {
            if (sec.busy || token === null) {
              return;
            }
            sec.busy = true;
            sec.error = null;
            sec.status = null;
            rerender();
            void api.deletePasskey(token, item.id).then((res) => {
              sec.busy = false;
              if (res.ok) {
                sec.items = sec.items.filter((x) => x.id !== item.id);
                sec.status = `パスキー「${item.label}」を削除しました。`;
                void store.refreshSystemStatus();
              } else {
                sec.error = res.error;
              }
              rerender();
            });
          },
          {
            className: "btn",
            disabled: sec.busy,
            attrs: { "data-action": `delete-passkey-${item.id}` },
          },
        ),
      ]);
      list.appendChild(row);
    }
    wrapper.appendChild(list);
  }

  const labelInput = el(doc, "input", {
    className: "form-input",
    attrs: {
      type: "text",
      placeholder: "端末名（例: iPhone, Pixel など・任意）",
      "data-testid": "settings-passkey-label",
    },
  });
  labelInput.value = sec.labelDraft;
  labelInput.addEventListener("input", () => {
    sec.labelDraft = labelInput.value;
  });

  const supported = browserSupportsWebAuthn();
  wrapper.appendChild(labelInput);
  wrapper.appendChild(
    el(doc, "div", { className: "row-actions" }, [
      touchButton(
        doc,
        sec.busy ? "登録中..." : "この端末でパスキーを登録",
        () => {
          if (sec.busy || token === null || !supported) {
            return;
          }
          void registerPasskeyOnThisDevice(token, store, sec, rerender, api);
        },
        {
          className: supported ? "btn btn--primary" : "btn btn--disabled-look",
          disabled: sec.busy || !supported,
          attrs: { "data-action": "register-passkey" },
        },
      ),
    ]),
  );

  if (!supported) {
    wrapper.appendChild(
      el(doc, "span", {
        className: "metric-label",
        text: "※ このブラウザまたは接続（非 HTTPS 等）ではパスキーを登録できません。HTTPS 接続したスマホや PC から登録してください。",
      }),
    );
  }

  return wrapper;
}

async function registerPasskeyOnThisDevice(
  token: string,
  store: AppStore,
  sec: PasskeySectionState,
  rerender: () => void,
  api: PasskeyApiClient,
): Promise<void> {
  sec.busy = true;
  sec.error = null;
  sec.status = null;
  rerender();

  const optRes = await api.getRegistrationOptions(token);
  if (!optRes.ok) {
    sec.busy = false;
    sec.error = optRes.error;
    rerender();
    return;
  }

  let regResponse: Awaited<ReturnType<typeof startRegistration>>;
  try {
    regResponse = await startRegistration({ optionsJSON: optRes.data.options });
  } catch (error) {
    sec.busy = false;
    sec.error =
      error instanceof Error && error.name === "NotAllowedError"
        ? "パスキー登録がキャンセルされました。"
        : error instanceof Error
          ? `パスキー登録に失敗しました: ${error.message}`
          : "パスキー登録に失敗しました";
    rerender();
    return;
  }

  const label = sec.labelDraft.trim().length > 0 ? sec.labelDraft.trim() : "My Passkey";
  const verifyRes = await api.verifyRegistration(token, {
    challengeId: optRes.data.challengeId,
    response: regResponse,
    label,
  });

  sec.busy = false;
  if (!verifyRes.ok) {
    sec.error = verifyRes.error;
    rerender();
    return;
  }

  sec.items = [...sec.items, verifyRes.data.passkey];
  sec.labelDraft = "";
  sec.status = `パスキー「${verifyRes.data.passkey.label}」を登録しました。`;
  void store.refreshSystemStatus();
  rerender();
}
