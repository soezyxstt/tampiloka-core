import { sql } from "drizzle-orm";
import type { IdentityDb } from "./db/index.js";

export const PORTAL_CLIENT_ID = "tampiloka-app";
export const STAGING_IDENTITY_ISSUER = "https://auth-staging.tampiloka.site";
export const DEPLOY_CLI_CLIENT_ID = "tampiloka-deploy-cli";
export const DEPLOY_CLI_REDIRECT_URI = "http://127.0.0.1/oauth/callback";
export const NATIVE_CLIENT_ID = "tampiloka-app-native";
export const NATIVE_REDIRECT_URI = "tampiloka://auth/callback";
export const NATIVE_WEBVIEW_ORIGINS = [
  "https://localhost",
  "capacitor://localhost",
  "http://tauri.localhost",
  "tauri://localhost",
] as const;

export function isNativeOrigin(origin: string | null | undefined): boolean {
  return !!origin && NATIVE_WEBVIEW_ORIGINS.some((allowed) => allowed === origin);
}
export const WORKSPACE_SCOPE = "tampiloka:workspaces";
export const PORTAL_SCOPES = [
  "openid",
  "profile",
  "email",
  "offline_access",
  WORKSPACE_SCOPE,
];

export function getPortalConfig(identityUrl: string, redirectUrl: string, deployCli = false) {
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
  return { issuer: identity.origin, redirectUri: redirect.href, deployCli };
}

export type PortalConfig = ReturnType<typeof getPortalConfig>;

export function firstPartyClients(portal: PortalConfig) {
  const portalGrant = { scopes: PORTAL_SCOPES, grantTypes: ["authorization_code", "refresh_token"], skipConsent: true };
  const clients = [
    { clientId: PORTAL_CLIENT_ID, name: "Tampiloka Web Portal", applicationType: "web", redirectUri: portal.redirectUri, ...portalGrant },
    { clientId: NATIVE_CLIENT_ID, name: "Tampiloka Native App", applicationType: "native", redirectUri: NATIVE_REDIRECT_URI, ...portalGrant },
  ];
  if (portal.deployCli) {
    clients.push({
      clientId: DEPLOY_CLI_CLIENT_ID, name: "Tampiloka CLI Staging", applicationType: "native",
      redirectUri: DEPLOY_CLI_REDIRECT_URI, scopes: [WORKSPACE_SCOPE],
      grantTypes: ["authorization_code"], skipConsent: false,
    });
  }
  return clients;
}

export async function isPortalReady(
  db: Pick<IdentityDb, "get">,
  portal: PortalConfig,
): Promise<boolean> {
  const registrations = firstPartyClients(portal);
  const allowedClients = sql.join(registrations.map(({ clientId, applicationType, redirectUri, skipConsent, grantTypes, scopes }) => sql`(
    client.client_id = ${clientId}
      AND client.application_type = ${applicationType}
      AND client.redirect_uris = ${JSON.stringify([redirectUri])}
      AND client.skip_consent = ${skipConsent ? 1 : 0}
      AND client.grant_types = ${JSON.stringify(grantTypes)}
      AND client.scopes = ${JSON.stringify(scopes)}
  )`), sql` OR `);
  const result = await db.get<{ ready: number }>(sql`
    SELECT (
      SELECT count(*) FROM identity_migrations
      WHERE version IN ('0001_identity', '0002_internal_admin')
    ) = 2 AND (
      SELECT count(*) FROM oauth_client AS client
      JOIN oauth_client_resource AS link ON link.client_id = client.client_id
      JOIN oauth_resource AS resource ON resource.identifier = link.resource_id
      WHERE (${allowedClients})
        AND client.disabled = 0
        AND client.client_secret IS NULL
        AND client.token_endpoint_auth_method = 'none'
        AND client.require_pkce = 1
        AND client.response_types = '["code"]'
        AND resource.identifier = ${portal.issuer}
        AND resource.disabled = 0
        AND resource.allowed_scopes = ${JSON.stringify(PORTAL_SCOPES)}
        AND (SELECT count(*) FROM oauth_client_resource WHERE client_id = client.client_id) = 1
    ) = ${registrations.length} AS ready
  `);
  return result?.ready === 1;
}
