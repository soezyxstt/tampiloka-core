import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { serve } from "@hono/node-server";
import { createIdentityAuth, getEnabledGoogleProvider } from "./auth.js";
import { createIdentityApp } from "./app.js";
import { bootstrapIdentitySchema } from "./db/bootstrap.js";
import { createIdentityDb } from "./db/index.js";
import { sendViaHttp2 } from "./native-apns.js";
import { nativeDeliveryOptions } from "./native-providers.js";
import { purgeExpiredFeedbackScreenshots } from "./feedback-retention.js";
import { getPortalConfig } from "./portal.js";

const port = Number(process.env.PORT ?? 8788);
const databaseUrl = process.env.DATABASE_URL ?? "file:.data/identity.db";
const baseURL = process.env.BETTER_AUTH_URL ?? `http://127.0.0.1:${port}`;
const issuer = new URL(baseURL).origin;
const portal = process.env.PORTAL_REDIRECT_URI
  ? getPortalConfig(baseURL, process.env.PORTAL_REDIRECT_URI, false, {
      webAdminRedirectUrl: process.env.WEB_ADMIN_REDIRECT_URI,
      loginPageUrl: process.env.LOGIN_PAGE_URL,
    })
  : undefined;
const DEV_DEFAULT_SECRET =
  "dev-only-tampiloka-identity-secret-change-in-production-32chars";
const isExplicitDevOrTest =
  process.env.NODE_ENV === "development" || process.env.NODE_ENV === "test";
const envSecret = process.env.BETTER_AUTH_SECRET?.trim();
if (
  !isExplicitDevOrTest &&
  (!envSecret || envSecret.length < 32 || envSecret === DEV_DEFAULT_SECRET)
) {
  throw new Error(
    "BETTER_AUTH_SECRET must be set to a strong secret (>= 32 characters) outside development/test mode",
  );
}
const secret = envSecret || DEV_DEFAULT_SECRET;

if (databaseUrl.startsWith("file:")) {
  const filePath = databaseUrl.slice("file:".length);
  if (filePath !== ":memory:") {
    mkdirSync(dirname(filePath), { recursive: true });
  }
}

const { client, db } = createIdentityDb({
  url: databaseUrl,
  authToken: process.env.DATABASE_AUTH_TOKEN,
});

await bootstrapIdentitySchema(client);

setInterval(() => {
  void purgeExpiredFeedbackScreenshots(db).catch(() => {
    console.error("Identity screenshot cleanup failed");
  });
}, 3_600_000).unref();

const trustedOrigins = (
  process.env.TRUSTED_ORIGINS ??
  "http://127.0.0.1:3000,http://127.0.0.1:3002,http://127.0.0.1:5173,http://127.0.0.1:5175,http://localhost:3000,http://localhost:3002,http://localhost:5173,http://localhost:5175"
)
  .split(",")
  .map((s) => s.trim())
  .filter(Boolean);

const auth = createIdentityAuth({
  db,
  secret,
  baseURL,
  issuer,
  trustedOrigins,
  loginPage: process.env.LOGIN_PAGE_URL,
  consentPage: process.env.CONSENT_PAGE_URL,
  google: getEnabledGoogleProvider({
    GOOGLE_SIGN_IN_ENABLED: process.env.GOOGLE_SIGN_IN_ENABLED,
    GOOGLE_CLIENT_ID: process.env.GOOGLE_CLIENT_ID,
    GOOGLE_CLIENT_SECRET: process.env.GOOGLE_CLIENT_SECRET,
  }),
  resendApiKey: process.env.RESEND_API_KEY,
  emailFrom: process.env.EMAIL_FROM,
  rateLimitEnabled: !isExplicitDevOrTest,
});

const app = createIdentityApp({
  db,
  auth,
  issuer,
  portal,
  loginPage: process.env.LOGIN_PAGE_URL,
  trustedOrigins,
  clientLandingDomainSuffixes: process.env.CLIENT_LANDING_DOMAIN_SUFFIXES?.split(",").map((suffix) => suffix.trim()),
  clientLandingProvisioningKey: process.env.CLIENT_LANDING_PROVISIONING_KEY,
  introspectionApiKey: process.env.INTROSPECTION_API_KEY,
  nativeDelivery: nativeDeliveryOptions(process.env, sendViaHttp2),
  readyCacheTtlMs: 15_000,
});

serve({ fetch: app.fetch, port }, () => {
  console.log(`[tampiloka-identity] listening on ${baseURL}`);
});
