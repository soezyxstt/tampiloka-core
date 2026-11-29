import { createIdentityAuth } from "./auth.js";
import { createIdentityApp } from "./app.js";
import { createIdentityDb } from "./db/index.js";

export interface WorkerEnv {
  DATABASE_URL: string;
  DATABASE_AUTH_TOKEN?: string;
  BETTER_AUTH_SECRET: string;
  BETTER_AUTH_URL: string;
  TRUSTED_ORIGINS?: string;
  LOGIN_PAGE_URL?: string;
  CONSENT_PAGE_URL?: string;
  GOOGLE_CLIENT_ID?: string;
  GOOGLE_CLIENT_SECRET?: string;
  INTROSPECTION_API_KEY?: string;
}

export default {
  async fetch(request: Request, env: WorkerEnv): Promise<Response> {
    const { db } = createIdentityDb({
      url: env.DATABASE_URL,
      authToken: env.DATABASE_AUTH_TOKEN,
    });
    const trustedOrigins = (env.TRUSTED_ORIGINS ?? "")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);

    const auth = createIdentityAuth({
      db,
      secret: env.BETTER_AUTH_SECRET,
      baseURL: env.BETTER_AUTH_URL,
      trustedOrigins,
      loginPage: env.LOGIN_PAGE_URL,
      consentPage: env.CONSENT_PAGE_URL,
      google:
        env.GOOGLE_CLIENT_ID && env.GOOGLE_CLIENT_SECRET
          ? {
              clientId: env.GOOGLE_CLIENT_ID,
              clientSecret: env.GOOGLE_CLIENT_SECRET,
            }
          : undefined,
    });

    const app = createIdentityApp({
      db,
      auth,
      trustedOrigins,
      introspectionApiKey: env.INTROSPECTION_API_KEY,
    });

    return app.fetch(request);
  },
};
