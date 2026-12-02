import { createIdentityAuth } from "./auth.js";
import { createIdentityApp } from "./app.js";
import { createIdentityDb } from "./db/index.js";
import { getPortalConfig } from "./portal.js";

export interface WorkerEnv {
  DATABASE_URL: string;
  DATABASE_AUTH_TOKEN?: string;
  BETTER_AUTH_SECRET: string;
  BETTER_AUTH_URL: string;
  PORTAL_REDIRECT_URI: string;
  TRUSTED_ORIGINS?: string;
  CLIENT_LANDING_DOMAIN_SUFFIXES?: string;
  CLIENT_LANDING_PROVISIONING_KEY?: string;
  LOGIN_PAGE_URL?: string;
  CONSENT_PAGE_URL?: string;
  GOOGLE_CLIENT_ID?: string;
  GOOGLE_CLIENT_SECRET?: string;
  INTROSPECTION_API_KEY?: string;
}

export default {
  async fetch(request: Request, env: WorkerEnv): Promise<Response> {
    if (!env.DATABASE_URL || !env.DATABASE_AUTH_TOKEN || !env.BETTER_AUTH_SECRET) {
      return Response.json({ ok: false, service: "tampiloka-identity" }, { status: 503 });
    }
    const portal = getPortalConfig(env.BETTER_AUTH_URL, env.PORTAL_REDIRECT_URI);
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
      issuer: portal.issuer,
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
      portal,
      trustedOrigins,
      clientLandingDomainSuffixes: env.CLIENT_LANDING_DOMAIN_SUFFIXES?.split(",").map((suffix) => suffix.trim()),
      clientLandingProvisioningKey: env.CLIENT_LANDING_PROVISIONING_KEY,
      introspectionApiKey: env.INTROSPECTION_API_KEY,
    });

    return app.fetch(request);
  },
};
