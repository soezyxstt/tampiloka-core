import { APIError } from "better-auth/api";
import { isStagingQaRecipient, type QaMailbox } from "./qa-email.js";

export type MailFetch = (input: string, init: RequestInit) => Promise<Response>;

export interface TransactionalMailerOptions {
  baseURL: string;
  qaMailbox?: QaMailbox;
  resendApiKey?: string;
  emailFrom?: string;
  fetchFn?: MailFetch;
  timeoutMs?: number;
}

export interface TransactionalMailer {
  isConfigured(): boolean;
  sendVerificationEmail(input: { user: { email: string }; url: string }): Promise<void>;
  sendResetPassword(input: { user: { email: string }; url: string; token: string }): Promise<void>;
}

const RESEND_ENDPOINT = "https://api.resend.com/emails";
const QA_CAPTURE_URL = "https://qa-mailbox.internal/messages";
const DEFAULT_TIMEOUT_MS = 10_000;

function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function emailNotConfigured() {
  return new APIError("SERVICE_UNAVAILABLE", {
    code: "EMAIL_NOT_CONFIGURED",
    message: "Email delivery isn't configured",
  });
}

function emailUnavailable() {
  return new APIError("SERVICE_UNAVAILABLE", { message: "Email delivery unavailable" });
}

/**
 * Workers-native transactional mailer.
 *
 * Delivery order:
 * 1. Staging QA recipients (`@tampiloka.invalid`) go to the QA mailbox when
 *    the binding exists, preserving the existing verification contract.
 *    Password-reset links never use the mailbox: its contract only accepts
 *    verification URLs, so resets fail closed unless Resend is configured.
 * 2. Everything else goes to the Resend HTTPS API when both `RESEND_API_KEY`
 *    and `EMAIL_FROM` are configured.
 *
 * When neither path applies the mailer fails closed with
 * `EMAIL_NOT_CONFIGURED`. Errors and logs are sanitized: the API key, email
 * addresses, verification/reset URLs, and provider response bodies are never
 * logged or returned to callers.
 */
export function createTransactionalMailer(options: TransactionalMailerOptions): TransactionalMailer {
  const apiKey = options.resendApiKey?.trim() ?? "";
  const from = options.emailFrom?.trim() ?? "";
  const resendConfigured = Boolean(apiKey && from);
  const doFetch: MailFetch = options.fetchFn ?? ((input, init) => fetch(input, init));
  const timeoutMs = options.timeoutMs && options.timeoutMs > 0 ? options.timeoutMs : DEFAULT_TIMEOUT_MS;

  function logFailure(
    kind: "verification" | "reset",
    reason: "timeout" | "http_error" | "network_error" | "not_configured" | "qa_unavailable",
    status?: number,
  ) {
    console.error("EMAIL_DELIVERY_FAILED", {
      kind,
      reason,
      ...(status !== undefined && { status }),
    });
  }

  async function sendViaResend(
    kind: "verification" | "reset",
    to: string,
    subject: string,
    linkLabel: string,
    intro: string,
    link: string,
  ) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const response = await doFetch(RESEND_ENDPOINT, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${apiKey}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          from,
          to: [to],
          subject,
          html: `<!doctype html><html lang="id"><body><p>${intro}</p>`
            + `<p><a href="${escapeHtml(link)}">${linkLabel}</a></p>`
            + `<p>Atau buka tautan berikut:<br>${escapeHtml(link)}</p>`
            + `<p>Tautan hanya berlaku satu kali dan akan kedaluwarsa. Jika Anda tidak memintanya, abaikan email ini.</p></body></html>`,
          text: `${intro}\n\n${linkLabel}: ${link}\n\nTautan hanya berlaku satu kali dan akan kedaluwarsa. Jika Anda tidak memintanya, abaikan email ini.`,
        }),
        signal: controller.signal,
      });
      if (response.ok) return;
      logFailure(kind, "http_error", response.status);
      await response.body?.cancel().catch(() => {});
      throw emailUnavailable();
    } catch (error) {
      if (error instanceof APIError) throw error;
      logFailure(kind, controller.signal.aborted ? "timeout" : "network_error");
      throw emailUnavailable();
    } finally {
      clearTimeout(timer);
    }
  }

  return {
    isConfigured: () => resendConfigured,

    async sendVerificationEmail({ user, url }) {
      if (isStagingQaRecipient(user.email) && options.qaMailbox) {
        try {
          const response = await options.qaMailbox.fetch(QA_CAPTURE_URL, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ recipient: user.email, verificationUrl: url }),
            // This Worker compatibility date supports manual redirects. Only 204 succeeds.
            redirect: "manual",
            signal: AbortSignal.timeout(timeoutMs),
          });
          if (response.status === 204) return;
        } catch {
          // A binding failure must not expose downstream errors or their request details.
        }
        logFailure("verification", "qa_unavailable");
        throw new APIError("SERVICE_UNAVAILABLE", { message: "QA verification delivery unavailable" });
      }

      if (!resendConfigured) {
        logFailure("verification", "not_configured");
        throw emailNotConfigured();
      }

      await sendViaResend(
        "verification",
        user.email,
        "Verifikasi email Tampiloka Anda",
        "Verifikasi email saya",
        "Konfirmasi alamat email Anda untuk menyelesaikan pendaftaran Tampiloka.",
        url,
      );
    },

    async sendResetPassword({ user, token }) {
      if (!resendConfigured) {
        logFailure("reset", "not_configured");
        throw emailNotConfigured();
      }

      const resetUrl = new URL("/reset-password", options.baseURL);
      resetUrl.searchParams.set("token", token);
      await sendViaResend(
        "reset",
        user.email,
        "Atur ulang kata sandi Tampiloka Anda",
        "Atur ulang kata sandi",
        "Anda meminta mengatur ulang kata sandi Tampiloka Anda.",
        resetUrl.href,
      );
    },
  };
}
