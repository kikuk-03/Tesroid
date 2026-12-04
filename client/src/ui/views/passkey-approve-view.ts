import { browserSupportsWebAuthn, startAuthentication } from "@simplewebauthn/browser";
import { PasskeyApiClient } from "../../state/index.js";
import { el, getDoc, touchButton } from "../dom.js";

type ApprovePhase = "READY" | "VERIFYING" | "APPROVED" | "ERROR";

export function mountPasskeyApproveView(
  root: HTMLElement,
  challengeId: string,
  api = new PasskeyApiClient(),
): () => void {
  const doc = getDoc(root);
  let disposed = false;
  let phase: ApprovePhase = "READY";
  let message: string | null = null;
  let roleLabel = "メインセッション";

  const render = (): void => {
    if (disposed) {
      return;
    }

    const shell = el(doc, "div", {
      className: "screen-shell",
      attrs: { "data-testid": "passkey-approve-screen" },
    });
    const card = el(doc, "section", { className: "screen-card passkey-approve-card" });

    card.appendChild(el(doc, "h2", { text: "Tesroid パスキー承認" }));

    if (phase === "APPROVED") {
      card.appendChild(
        el(doc, "div", {
          className: "success-banner",
          text: "ログインを承認しました！テスラ画面に戻ってください。",
          attrs: { "data-testid": "passkey-approve-success" },
        }),
      );
      card.appendChild(
        el(doc, "p", {
          text: "このページは閉じて構いません。",
        }),
      );
      shell.appendChild(card);
      root.replaceChildren(shell);
      return;
    }

    card.appendChild(
      el(doc, "p", {
        text: `別端末（テスラ等）からの ${roleLabel} ログイン要求を、この端末のパスキーで承認します。`,
      }),
    );

    if (!browserSupportsWebAuthn()) {
      card.appendChild(
        el(doc, "div", {
          className: "error-banner",
          text: "このブラウザまたは接続（非 HTTPS 等）ではパスキーを利用できません。",
          attrs: { "data-testid": "passkey-approve-unsupported" },
        }),
      );
      shell.appendChild(card);
      root.replaceChildren(shell);
      return;
    }

    if (message !== null) {
      card.appendChild(
        el(doc, "div", {
          className: "error-banner",
          text: message,
          attrs: { "data-testid": "passkey-approve-error" },
        }),
      );
    }

    card.appendChild(
      el(doc, "div", { className: "row-actions" }, [
        touchButton(
          doc,
          phase === "VERIFYING" ? "認証中..." : "パスキーで承認する",
          () => {
            if (phase === "VERIFYING") {
              return;
            }
            void runApproval();
          },
          {
            className: "btn btn--primary",
            disabled: phase === "VERIFYING",
            attrs: { "data-action": "approve-passkey-qr" },
          },
        ),
      ]),
    );

    shell.appendChild(card);
    root.replaceChildren(shell);
  };

  const runApproval = async (): Promise<void> => {
    phase = "VERIFYING";
    message = null;
    render();

    const optRes = await api.getQrAuthOptions(challengeId);
    if (disposed) {
      return;
    }
    if (!optRes.ok) {
      phase = "ERROR";
      message =
        optRes.status === 404
          ? "QR コードの有効期限が切れています。テスラ側で新しい QR コードを表示してください。"
          : optRes.error;
      render();
      return;
    }

    roleLabel =
      optRes.data.role === "SECONDARY_STREAMING" ? "2 台目セッション" : "メインセッション";

    let assertion: Awaited<ReturnType<typeof startAuthentication>>;
    try {
      assertion = await startAuthentication({ optionsJSON: optRes.data.options });
    } catch (error) {
      if (disposed) {
        return;
      }
      phase = "ERROR";
      message =
        error instanceof Error && error.name === "NotAllowedError"
          ? "パスキー認証がキャンセルされました。もう一度お試しください。"
          : error instanceof Error
            ? `パスキー認証に失敗しました: ${error.message}`
            : "パスキー認証に失敗しました";
      render();
      return;
    }

    const verifyRes = await api.verifyQrApproval({
      challengeId,
      response: assertion,
    });
    if (disposed) {
      return;
    }
    if (!verifyRes.ok) {
      phase = "ERROR";
      message = verifyRes.error;
      render();
      return;
    }

    phase = "APPROVED";
    message = null;
    render();
  };

  render();

  return () => {
    disposed = true;
    root.replaceChildren();
  };
}
