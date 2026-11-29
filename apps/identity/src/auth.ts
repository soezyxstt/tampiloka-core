import { betterAuth } from "better-auth";
import { drizzleAdapter } from "better-auth/adapters/drizzle";
import { jwt } from "better-auth/plugins";
import { oauthProvider } from "@better-auth/oauth-provider";
import type { IdentityDb } from "./db/index.js";
import * as schema from "./db/schema.js";

export interface CreateIdentityAuthOptions {
  db: IdentityDb;
  secret: string;
  baseURL: string;
  trustedOrigins?: string[];
  loginPage?: string;
  consentPage?: string;
  google?: {
    clientId: string;
    clientSecret: string;
  };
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
    baseURL: options.baseURL,
    trustedOrigins: options.trustedOrigins ?? [],
    disabledPaths: ["/token"],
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
        },
      }),
      oauthProvider({
        loginPage: options.loginPage ?? "/sign-in",
        consentPage: options.consentPage ?? "/consent",
        scopes: [
          "openid",
          "profile",
          "email",
          "offline_access",
          "tampiloka:workspaces",
        ],
      }),
    ],
  });
}

export type IdentityAuth = ReturnType<typeof createIdentityAuth>;
