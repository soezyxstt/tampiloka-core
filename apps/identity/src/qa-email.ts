import { APIError, createAuthMiddleware } from "better-auth/api";
import { STAGING_IDENTITY_ISSUER } from "./portal.js";

export interface QaMailbox {
  fetch(url: string, init: RequestInit): Promise<Response>;
}

const recipients = new Set([
  "qa-owner@tampiloka.invalid",
  "qa-cashier@tampiloka.invalid",
  "qa-outside@tampiloka.invalid",
]);
export function isStagingQaRecipient(email: string): boolean {
  return recipients.has(email);
}

const authPath = "/api/auth";
const sendPath = "/send-verification-email";
const verifyPath = "/verify-email";

function stagingAuthUrl(raw: string | undefined, path: string) {
  if (!raw || !URL.canParse(raw)) return;
  const url = new URL(raw);
  if (url.origin === STAGING_IDENTITY_ISSUER && url.pathname === authPath + path &&
      !url.username && !url.password && !url.hash) return url;
}

function hasVerificationQuery(url: URL) {
  const query = url.searchParams;
  if (query.getAll("token").length !== 1 || !query.get("token")) return false;
  // The mailbox operator omits the callback to receive JSON from Better Auth.
  return query.size === 1 || (query.size === 2 && query.get("callbackURL") === "/");
}

export function stagingQaEmailOptions(baseURL: string, mailbox?: QaMailbox) {
  if (baseURL !== STAGING_IDENTITY_ISSUER || !mailbox) return {};

  return {
    hooks: {
      before: createAuthMiddleware(async (ctx) => {
        if (ctx.path !== sendPath && ctx.path !== verifyPath) return;

        ctx.setHeader("Cache-Control", "no-store");
        ctx.setHeader("Referrer-Policy", "no-referrer");
        const requestUrl = stagingAuthUrl(ctx.request?.url, ctx.path);
        if (!requestUrl) throw new APIError("FORBIDDEN", { message: "Invalid verification origin" });

        if (ctx.path === sendPath) {
          if (!recipients.has(ctx.body?.email)) {
            throw new APIError("BAD_REQUEST", {
              code: "VERIFICATION_EMAIL_NOT_ENABLED",
              message: "Verification email isn't enabled",
            });
          }
          if (ctx.body.callbackURL === undefined || ctx.body.callbackURL === "/") return;
        } else if (hasVerificationQuery(requestUrl)) {
          return;
        }

        throw new APIError("BAD_REQUEST", { message: "Invalid verification link or callback" });
      }),
    },
    emailVerification: {
      // Explicit resend supports QA accounts created before this binding was enabled.
      sendOnSignUp: false,
      expiresIn: 600,
      autoSignInAfterVerification: false,
      async sendVerificationEmail({ user, url }: { user: { email: string }; url: string }, request?: Request) {
        const generatedLink = stagingAuthUrl(url, verifyPath);
        if (!recipients.has(user.email) || !stagingAuthUrl(request?.url, sendPath) ||
            !generatedLink || !hasVerificationQuery(generatedLink) ||
            generatedLink.searchParams.get("callbackURL") !== "/") {
          throw new APIError("FORBIDDEN", { message: "Invalid QA verification delivery" });
        }

        try {
          const response = await mailbox.fetch("https://qa-mailbox.internal/messages", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ recipient: user.email, verificationUrl: url }),
            // This Worker compatibility date supports manual redirects. Only 204 succeeds.
            redirect: "manual",
            signal: AbortSignal.timeout(10_000),
          });
          if (response.status === 204) return;
        } catch {
          // A binding failure must not expose downstream errors or their request details.
        }
        throw new APIError("SERVICE_UNAVAILABLE", { message: "QA verification delivery unavailable" });
      },
    },
  };
}
