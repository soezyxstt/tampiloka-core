import { sql } from "drizzle-orm";
import type { IdentityDb } from "./db/index.js";

export const PORTAL_CLIENT_ID = "tampiloka-app";
export const STAGING_IDENTITY_ISSUER = "https://auth-staging.tampiloka.site";
export const DEPLOY_CLI_CLIENT_ID = "tampiloka-deploy-cli";
export const DEPLOY_CLI_REDIRECT_URI = "http://127.0.0.1/oauth/callback";
export const NATIVE_CLIENT_ID = "tampiloka-app-native";
export const NATIVE_REDIRECT_URI = "tampiloka://auth/callback";
export const WEB_ADMIN_CLIENT_ID = "tampiloka-web";
export const WEB_ADMIN_REDIRECT_PATH = "/api/web-auth/callback";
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
/** `tampiloka-web` mirrors `tampiloka-app`: same scopes, grants and consent posture. */
export const WEB_ADMIN_SCOPES = PORTAL_SCOPES;

export interface PortalConfigOptions {
  /** Explicit `tampiloka-web` callback (`WEB_ADMIN_REDIRECT_URI`). Wins over every default. */
  webAdminRedirectUrl?: string;
  /**
   * Portal login page (`LOGIN_PAGE_URL`). When no explicit web-admin redirect
   * is configured, the web-admin callback is derived from this URL's origin,
   * e.g. `https://tampiloka.site/auth/sign-in` →
   * `https://tampiloka.site/api/web-auth/callback`.
   */
  loginPageUrl?: string;
}

function isAllowedWebUrl(url: URL): boolean {
  const loopback = url.hostname === "localhost" || url.hostname === "127.0.0.1";
  return url.protocol === "https:" || (url.protocol === "http:" && loopback);
}

function resolveWebAdminRedirectUri(redirect: URL, options: PortalConfigOptions): string {
  const explicit = options.webAdminRedirectUrl?.trim();
  if (explicit) {
    let url: URL;
    try {
      url = new URL(explicit);
    } catch {
      throw new Error("Invalid web admin redirect URI");
    }
    if (
      !isAllowedWebUrl(url) ||
      url.username || url.password || url.search || url.hash ||
      url.pathname !== WEB_ADMIN_REDIRECT_PATH
    ) {
      throw new Error("Invalid web admin redirect URI");
    }
    return url.href;
  }
  const loginPage = options.loginPageUrl?.trim();
  if (loginPage) {
    try {
      const url = new URL(loginPage);
      // A login-page origin we cannot safely derive a callback from must not
      // break the (already validated) portal configuration; fall through to
      // the portal-origin default below.
      if (!url.username && !url.password && isAllowedWebUrl(url)) {
        return new URL(WEB_ADMIN_REDIRECT_PATH, url.origin).href;
      }
    } catch {
      // Fall through to the portal-origin default below.
    }
  }
  return new URL(WEB_ADMIN_REDIRECT_PATH, redirect.origin).href;
}

export function getPortalConfig(
  identityUrl: string,
  redirectUrl: string,
  deployCli = false,
  options: PortalConfigOptions = {},
) {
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
  const webAdminRedirectUri = resolveWebAdminRedirectUri(redirect, options);
  return { issuer: identity.origin, redirectUri: redirect.href, webAdminRedirectUri, deployCli };
}

export type PortalConfig = ReturnType<typeof getPortalConfig>;

export function firstPartyClients(portal: PortalConfig) {
  const portalGrant = { scopes: PORTAL_SCOPES, grantTypes: ["authorization_code", "refresh_token"], skipConsent: true };
  const clients = [
    { clientId: PORTAL_CLIENT_ID, name: "Tampiloka Web Portal", applicationType: "web", redirectUri: portal.redirectUri, ...portalGrant },
    { clientId: NATIVE_CLIENT_ID, name: "Tampiloka Native App", applicationType: "native", redirectUri: NATIVE_REDIRECT_URI, ...portalGrant },
    // First-party web-admin client for tampiloka.site (/admin, /docs/internal).
    // Mirrors tampiloka-app exactly: public client (no secret), PKCE required,
    // authorization-code + refresh grants, consent skipped (see provision.ts /
    // isPortalReady, which enforce client_secret IS NULL, auth method 'none',
    // require_pkce=1 and response_types ["code"] for every registration).
    { clientId: WEB_ADMIN_CLIENT_ID, name: "Tampiloka Web Admin", applicationType: "web", redirectUri: portal.webAdminRedirectUri, ...portalGrant },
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
