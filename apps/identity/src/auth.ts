import { betterAuth } from "better-auth";
import { drizzleAdapter } from "better-auth/adapters/drizzle";
import { jwt } from "better-auth/plugins";
import { oauthProvider } from "@better-auth/oauth-provider";
import type { IdentityDb } from "./db/index.js";
import * as schema from "./db/schema.js";
import { isNativeOrigin, PORTAL_SCOPES } from "./portal.js";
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
  qaMailbox?: QaMailbox;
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

  return betterAuth({
    secret: options.secret,
    ...(options.quiet && { logger: { disabled: true }, onAPIError: { throw: true } }),
    baseURL: options.baseURL,
    ...stagingQaEmailOptions(options.baseURL, options.qaMailbox),
    ...(options.cloudflareIngress && {
      advanced: { ipAddress: { ipAddressHeaders: [CLOUDFLARE_CLIENT_IP_HEADER] } },
      rateLimit: { enabled: true },
    }),
    trustedOrigins: (options.trustedOrigins ?? []).filter((origin) => !isNativeOrigin(origin)),
    emailAndPassword: {
      enabled: true,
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
