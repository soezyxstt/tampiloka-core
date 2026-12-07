import { CLOUDFLARE_CLIENT_IP_HEADER, createIdentityAuth, getEnabledGoogleProvider } from "./auth.js";
import { createIdentityApp } from "./app.js";
import { createIdentityDb } from "./db/index.js";
import { sweepNativeDeliveries } from "./native-delivery.js";
import { nativeDeliveryOptions } from "./native-providers.js";
import { purgeExpiredFeedbackScreenshots } from "./feedback-retention.js";
import { getPortalConfig, STAGING_IDENTITY_ISSUER } from "./portal.js";
import type { QaMailbox } from "./qa-email.js";

type NativeProviderEnv = Parameters<typeof nativeDeliveryOptions>[0];

export interface WorkerEnv extends NativeProviderEnv {
  DATABASE_URL: string;
  DATABASE_AUTH_TOKEN?: string;
  BETTER_AUTH_SECRET: string;
  BETTER_AUTH_URL: string;
  PORTAL_REDIRECT_URI: string;
  /** Explicit `tampiloka-web` callback; defaults from `LOGIN_PAGE_URL`'s origin. */
  WEB_ADMIN_REDIRECT_URI?: string;
  TRUSTED_ORIGINS?: string;
  CLIENT_LANDING_DOMAIN_SUFFIXES?: string;
  CLIENT_LANDING_PROVISIONING_KEY?: string;
  LOGIN_PAGE_URL?: string;
  CONSENT_PAGE_URL?: string;
  GOOGLE_CLIENT_ID?: string;
  GOOGLE_CLIENT_SECRET?: string;
  GOOGLE_SIGN_IN_ENABLED?: string;
  QA_MAILBOX?: QaMailbox;
  RESEND_API_KEY?: string;
  EMAIL_FROM?: string;
  WORKER_VERSION?: { id: string };
  INTROSPECTION_API_KEY?: string;
}

export default {
  async fetch(request: Request, env: WorkerEnv): Promise<Response> {
    if (!env.DATABASE_URL || !env.DATABASE_AUTH_TOKEN || !env.BETTER_AUTH_SECRET) {
      return Response.json({ ok: false, service: "tampiloka-identity" }, { status: 503 });
    }
    const portal = getPortalConfig(env.BETTER_AUTH_URL, env.PORTAL_REDIRECT_URI,
      new URL(env.BETTER_AUTH_URL).origin === STAGING_IDENTITY_ISSUER,
      { webAdminRedirectUrl: env.WEB_ADMIN_REDIRECT_URI, loginPageUrl: env.LOGIN_PAGE_URL });
    // Cloudflare sets the connecting IP on direct ingress. Same-zone Worker
    // subrequests can change that value through their x-real-ip header.
    const clientIp = "cf" in request && request.cf && !request.headers.has("cf-worker")
      ? request.headers.get(CLOUDFLARE_CLIENT_IP_HEADER)
      : null;
    const google = getEnabledGoogleProvider(env);
    const { db } = createIdentityDb({
      url: env.DATABASE_URL,
      authToken: env.DATABASE_AUTH_TOKEN,
    });
    const trustedOrigins = (env.TRUSTED_ORIGINS ?? "").split(",").map((origin) => origin.trim()).filter(Boolean);

    const auth = createIdentityAuth({
      db,
      secret: env.BETTER_AUTH_SECRET,
      baseURL: env.BETTER_AUTH_URL,
      issuer: portal.issuer,
      trustedOrigins,
      loginPage: env.LOGIN_PAGE_URL,
      consentPage: env.CONSENT_PAGE_URL,
      google,
      qaMailbox: env.QA_MAILBOX,
      resendApiKey: env.RESEND_API_KEY,
      emailFrom: env.EMAIL_FROM,
      quiet: portal.deployCli,
      cloudflareIngress: portal.deployCli,
    });

    const app = createIdentityApp({
      db,
      auth,
      portal,
      // Always mount the password-reset pages whenever a portal is
      // configured (here: always, via getPortalConfig above) so reset links
      // to `${BETTER_AUTH_URL}/reset-password` resolve in production too.
      // The staging-only /sign-in and /consent pages inside interactiveAuth
      // remain gated on portal.deployCli.
      interactiveAuth: {
        secret: env.BETTER_AUTH_SECRET, googleEnabled: Boolean(google),
        consentPage: env.CONSENT_PAGE_URL,
        loginPage: env.LOGIN_PAGE_URL,
        includeSignInAndConsent: portal.deployCli,
        clientIp,
      },
      workerVersion: env.WORKER_VERSION?.id,
      trustedOrigins,
      clientLandingDomainSuffixes: env.CLIENT_LANDING_DOMAIN_SUFFIXES?.split(",").map((suffix) => suffix.trim()),
      clientLandingProvisioningKey: env.CLIENT_LANDING_PROVISIONING_KEY,
      introspectionApiKey: env.INTROSPECTION_API_KEY,
      nativeDelivery: nativeDeliveryOptions(env),
    });

    if (portal.deployCli && !clientIp && request.headers.has(CLOUDFLARE_CLIENT_IP_HEADER)) {
      const headers = new Headers(request.headers);
      headers.delete(CLOUDFLARE_CLIENT_IP_HEADER);
      return app.fetch(new Request(request, { headers }));
    }
    return app.fetch(request);
  },
  async scheduled(controller: { cron: string; scheduledTime?: number }, env: WorkerEnv) {
    const options = nativeDeliveryOptions(env);
    // The Worker uses a single minutely cron (Cloudflare Workers Free allows
    // only 5 crons per account), so the hourly feedback purge runs whenever
    // this tick lands at UTC :15 instead of via a second "15 * * * *" cron.
    // The legacy cron string still triggers the purge for backward
    // compatibility with existing callers/tests.
    const feedback = controller.cron === "15 * * * *" ||
      (controller.scheduledTime !== undefined && new Date(controller.scheduledTime).getUTCMinutes() === 15);
    const sweep = Boolean(options.publisherKey);
    if (!feedback && !sweep) return;
    if (!env.DATABASE_URL || !env.DATABASE_AUTH_TOKEN) throw new Error("IDENTITY_DATABASE_UNAVAILABLE");
    let connection: ReturnType<typeof createIdentityDb> | undefined;
    const failures: string[] = [];
    try {
      connection = createIdentityDb({ url: env.DATABASE_URL, authToken: env.DATABASE_AUTH_TOKEN });
      const { db } = connection;
      if (sweep) {
        try { await sweepNativeDeliveries(db, options); }
        catch { failures.push("NATIVE_DELIVERY_SWEEP_FAILED"); }
      }
      if (feedback) {
        try { await purgeExpiredFeedbackScreenshots(db); }
        catch { failures.push("FEEDBACK_RETENTION_FAILED"); }
      }
    } catch {
      failures.push(feedback && !sweep ? "FEEDBACK_RETENTION_FAILED" : "NATIVE_DELIVERY_SWEEP_FAILED");
    } finally {
      connection?.client.close();
    }
    if (failures.length > 0) {
      for (const message of failures) console.error(message);
      throw new Error(failures[0]);
    }
  },
};
