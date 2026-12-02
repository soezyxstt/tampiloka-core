import { sql } from "drizzle-orm";
import type { IdentityDb } from "./db/index.js";

export const PORTAL_CLIENT_ID = "tampiloka-app";
export const WORKSPACE_SCOPE = "tampiloka:workspaces";
export const PORTAL_SCOPES = [
  "openid",
  "profile",
  "email",
  "offline_access",
  WORKSPACE_SCOPE,
];

export function getPortalConfig(identityUrl: string, redirectUrl: string) {
  const identity = new URL(identityUrl);
  const redirect = new URL(redirectUrl);
  for (const url of [identity, redirect]) {
    const loopback = url.hostname === "localhost" || url.hostname === "127.0.0.1";
    if (
      (url.protocol !== "https:" && !(url.protocol === "http:" && loopback)) ||
      url.username || url.password || url.search || url.hash
    ) {
      throw new Error("Invalid Identity or portal callback URL");
    }
  }
  if (identity.pathname !== "/" || redirect.pathname !== "/auth/callback") {
    throw new Error("Identity must use an origin and portal callback must use /auth/callback");
  }
  return { issuer: identity.origin, redirectUri: redirect.href };
}

export type PortalConfig = ReturnType<typeof getPortalConfig>;

export async function isPortalReady(
  db: Pick<IdentityDb, "get">,
  portal: PortalConfig,
): Promise<boolean> {
  const result = await db.get<{ ready: number }>(sql`
    SELECT (
      SELECT count(*) FROM identity_migrations
      WHERE version IN ('0001_identity', '0002_internal_admin')
    ) = 2 AND EXISTS (
      SELECT 1 FROM oauth_client AS client
      JOIN oauth_client_resource AS link ON link.client_id = client.client_id
      JOIN oauth_resource AS resource ON resource.identifier = link.resource_id
      WHERE client.client_id = ${PORTAL_CLIENT_ID}
        AND client.disabled = 0
        AND client.client_secret IS NULL
        AND client.token_endpoint_auth_method = 'none'
        AND client.application_type = 'web'
        AND client.require_pkce = 1
        AND client.skip_consent = 1
        AND client.redirect_uris = ${JSON.stringify([portal.redirectUri])}
        AND client.grant_types = '["authorization_code","refresh_token"]'
        AND client.response_types = '["code"]'
        AND client.scopes = ${JSON.stringify(PORTAL_SCOPES)}
        AND resource.identifier = ${portal.issuer}
        AND resource.disabled = 0
        AND resource.allowed_scopes = ${JSON.stringify(PORTAL_SCOPES)}
        AND (SELECT count(*) FROM oauth_client_resource WHERE client_id = client.client_id) = 1
    ) AS ready
  `);
  return result?.ready === 1;
}
