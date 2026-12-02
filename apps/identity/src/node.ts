import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { serve } from "@hono/node-server";
import { createIdentityAuth } from "./auth.js";
import { createIdentityApp } from "./app.js";
import { bootstrapIdentitySchema } from "./db/bootstrap.js";
import { createIdentityDb } from "./db/index.js";
import { getPortalConfig } from "./portal.js";

const port = Number(process.env.PORT ?? 8788);
const databaseUrl = process.env.DATABASE_URL ?? "file:.data/identity.db";
const baseURL = process.env.BETTER_AUTH_URL ?? `http://127.0.0.1:${port}`;
const issuer = new URL(baseURL).origin;
const portal = process.env.PORTAL_REDIRECT_URI
  ? getPortalConfig(baseURL, process.env.PORTAL_REDIRECT_URI)
  : undefined;
const secret =
  process.env.BETTER_AUTH_SECRET ??
  "dev-only-tampiloka-identity-secret-change-in-production-32chars";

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
  google:
    process.env.GOOGLE_CLIENT_ID && process.env.GOOGLE_CLIENT_SECRET
      ? {
          clientId: process.env.GOOGLE_CLIENT_ID,
          clientSecret: process.env.GOOGLE_CLIENT_SECRET,
        }
      : undefined,
});

const app = createIdentityApp({
  db,
  auth,
  issuer,
  portal,
  trustedOrigins,
  clientLandingDomainSuffixes: process.env.CLIENT_LANDING_DOMAIN_SUFFIXES?.split(",").map((suffix) => suffix.trim()),
  clientLandingProvisioningKey: process.env.CLIENT_LANDING_PROVISIONING_KEY,
  introspectionApiKey: process.env.INTROSPECTION_API_KEY,
});

serve({ fetch: app.fetch, port }, () => {
  console.log(`[tampiloka-identity] listening on ${baseURL}`);
});
