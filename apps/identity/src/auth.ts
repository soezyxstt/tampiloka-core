import { betterAuth } from "better-auth";
import { drizzleAdapter } from "better-auth/adapters/drizzle";
import { jwt } from "better-auth/plugins";
import { oauthProvider } from "@better-auth/oauth-provider";
import type { IdentityDb } from "./db/index.js";
import * as schema from "./db/schema.js";
import { createTransactionalMailer, type MailFetch } from "./mailer.js";
import { isNativeOrigin, PORTAL_SCOPES, STAGING_IDENTITY_ISSUER } from "./portal.js";
import { stagingQaEmailOptions, type QaMailbox } from "./qa-email.js";

export const CLOUDFLARE_CLIENT_IP_HEADER = "cf-connecting-ip";

export interface CreateIdentityAuthOptions {
  db: IdentityDb;
  secret: string;
  baseURL: string;
  trustedOrigins?: string[];
  issuer?: string;
  loginPage?: string;
  consentPage?: string;
  quiet?: boolean;
  cloudflareIngress?: boolean;
  rateLimitEnabled?: boolean;
  qaMailbox?: QaMailbox;
  resendApiKey?: string;
  emailFrom?: string;
  /** Injectable fetch used by the transactional mailer (defaults to global fetch). */
  mailerFetch?: MailFetch;
  mailerTimeoutMs?: number;
  google?: {
    clientId: string;
    clientSecret: string;
  };
}

export function getEnabledGoogleProvider(settings: {
  GOOGLE_SIGN_IN_ENABLED?: string;
  GOOGLE_CLIENT_ID?: string;
  GOOGLE_CLIENT_SECRET?: string;
}): CreateIdentityAuthOptions["google"] {
  const { GOOGLE_SIGN_IN_ENABLED, GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET } = settings;
  if (GOOGLE_SIGN_IN_ENABLED !== "true" || !GOOGLE_CLIENT_ID || !GOOGLE_CLIENT_SECRET) return;
  return { clientId: GOOGLE_CLIENT_ID, clientSecret: GOOGLE_CLIENT_SECRET };
}

export function createIdentityAuth(options: CreateIdentityAuthOptions) {
  const socialProviders: Record<string, { clientId: string; clientSecret: string }> = {};
  if (options.google?.clientId && options.google?.clientSecret) {
    socialProviders.google = {
      clientId: options.google.clientId,
      clientSecret: options.google.clientSecret,
    };
  }

  const mailer = createTransactionalMailer({
    baseURL: options.baseURL,
    qaMailbox: options.qaMailbox,
    resendApiKey: options.resendApiKey,
    emailFrom: options.emailFrom,
    fetchFn: options.mailerFetch,
    timeoutMs: options.mailerTimeoutMs,
  });
  // Staging QA verification keeps its dedicated mailbox options (including
  // sendOnSignUp: false). Transactional verification/reset is only wired when
  // Resend is configured; otherwise Better Auth keeps its fail-closed defaults
  // (VERIFICATION_EMAIL_NOT_ENABLED / RESET_PASSWORD_DISABLED) and existing
  // deployments without a mailer are unchanged.
  const qaStaging = options.baseURL === STAGING_IDENTITY_ISSUER && Boolean(options.qaMailbox);
  const resendConfigured = mailer.isConfigured();

  return betterAuth({
    secret: options.secret,
    ...(options.quiet && { logger: { disabled: true }, onAPIError: { throw: true } }),
    baseURL: options.baseURL,
    ...stagingQaEmailOptions(options.baseURL, options.qaMailbox),
    ...(!qaStaging && resendConfigured ? {
      emailVerification: {
        sendOnSignUp: true,
        expiresIn: 3600,
        autoSignInAfterVerification: false,
        sendVerificationEmail: ({ user, url }: { user: { email: string }; url: string }) =>
          mailer.sendVerificationEmail({ user, url }),
      },
    } : {}),
    ...(options.cloudflareIngress && {
      advanced: { ipAddress: { ipAddressHeaders: [CLOUDFLARE_CLIENT_IP_HEADER] } },
    }),
    ...((options.rateLimitEnabled ?? options.cloudflareIngress) && {
      rateLimit: { enabled: true },
    }),
    trustedOrigins: (options.trustedOrigins ?? []).filter((origin) => !isNativeOrigin(origin)),
    emailAndPassword: {
      enabled: true,
      ...(resendConfigured ? {
        sendResetPassword: ({ user, url, token }: { user: { email: string }; url: string; token: string }) =>
          mailer.sendResetPassword({ user, url, token }),
      } : {}),
    },
    socialProviders,
    database: drizzleAdapter(options.db, {
      provider: "sqlite",
      schema,
    }),
    plugins: [
      jwt({
        jwt: {
          expirationTime: "15m",
          issuer: options.issuer,
        },
      }),
      oauthProvider({
        loginPage: options.loginPage ?? "/sign-in",
        consentPage: options.consentPage ?? "/consent",
        scopes: PORTAL_SCOPES,
        accessTokenExpiresIn: 15 * 60,
        allowDynamicClientRegistration: false,
        enforcePerClientResources: true,
      }),
    ],
  });
}

export type IdentityAuth = ReturnType<typeof createIdentityAuth>;
