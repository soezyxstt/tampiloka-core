import { mkdir } from "node:fs/promises";
import { dirname } from "node:path";
import { bootstrapIdentitySchema } from "./db/bootstrap.js";
import { createIdentityDb } from "./db/index.js";
import { provisionPortal } from "./db/provision.js";
import { getPortalConfig, STAGING_IDENTITY_ISSUER } from "./portal.js";

const { DATABASE_URL, DATABASE_AUTH_TOKEN, BETTER_AUTH_URL, PORTAL_REDIRECT_URI, WEB_ADMIN_REDIRECT_URI, LOGIN_PAGE_URL } = process.env;
if (!DATABASE_URL || !BETTER_AUTH_URL || !PORTAL_REDIRECT_URI) {
  console.error("Set DATABASE_URL, BETTER_AUTH_URL and PORTAL_REDIRECT_URI for the intended Identity environment");
  process.exit(1);
}

try {
  // WEB_ADMIN_REDIRECT_URI (or the LOGIN_PAGE_URL origin) must match the
  // Worker configuration, otherwise the registered tampiloka-web callback
  // differs from the one /ready verifies and provisioning fails closed.
  const portal = getPortalConfig(BETTER_AUTH_URL, PORTAL_REDIRECT_URI,
    new URL(BETTER_AUTH_URL).origin === STAGING_IDENTITY_ISSUER,
    { webAdminRedirectUrl: WEB_ADMIN_REDIRECT_URI, loginPageUrl: LOGIN_PAGE_URL });
  if (DATABASE_URL.startsWith("file:")) {
    await mkdir(dirname(DATABASE_URL.slice("file:".length)), { recursive: true });
  }
  const { client, db } = createIdentityDb({ url: DATABASE_URL, authToken: DATABASE_AUTH_TOKEN });
  try {
    await bootstrapIdentitySchema(client);
    await provisionPortal(db, portal);
    console.log("Identity schema and first-party client registrations verified");
  } finally {
    client.close();
  }
} catch {
  console.error("Identity provisioning failed. Check database connectivity, migration state and existing portal registration.");
  process.exitCode = 1;
}
