import { createHash, randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { eq } from "drizzle-orm";
import { decodeJwt } from "jose";
import { expect, it } from "vitest";
import { createIdentityApp } from "./app.js";
import { createIdentityAuth } from "./auth.js";
import { bootstrapIdentitySchema } from "./db/bootstrap.js";
import { createIdentityDb } from "./db/index.js";
import { provisionPortal } from "./db/provision.js";
import {
  internalAdminGrants,
  oauthClient,
  oauthClientResource,
  oauthResource,
  user,
} from "./db/schema.js";
import {
  DEPLOY_CLI_CLIENT_ID,
  firstPartyClients,
  getPortalConfig,
  isPortalReady,
  PORTAL_CLIENT_ID,
  PORTAL_SCOPES,
  WEB_ADMIN_CLIENT_ID,
  WEB_ADMIN_SCOPES,
} from "./portal.js";

const ISSUER = "https://identity.test";
const PORTAL_REDIRECT = "https://app.test/auth/callback";
const LOGIN_PAGE = "https://studio.test/auth/sign-in";
const LOGIN_ORIGIN = "https://studio.test";
const WEB_REDIRECT = "https://studio.test/api/web-auth/callback";

it("resolves the tampiloka-web redirect from explicit config, the login origin, then the portal origin", () => {
  // Explicit WEB_ADMIN_REDIRECT_URI wins over every default.
  expect(getPortalConfig(ISSUER, PORTAL_REDIRECT, false, {
    webAdminRedirectUrl: "http://127.0.0.1:3000/api/web-auth/callback",
    loginPageUrl: "https://tampiloka.site/auth/sign-in",
  }).webAdminRedirectUri).toBe("http://127.0.0.1:3000/api/web-auth/callback");

  // Production / staging defaults derive from the LOGIN_PAGE_URL origin.
  expect(getPortalConfig(ISSUER, PORTAL_REDIRECT, false, {
    loginPageUrl: "https://tampiloka.site/auth/sign-in",
  }).webAdminRedirectUri).toBe("https://tampiloka.site/api/web-auth/callback");
  expect(getPortalConfig(ISSUER, PORTAL_REDIRECT, false, {
    loginPageUrl: "https://staging.tampiloka.site/auth/sign-in",
  }).webAdminRedirectUri).toBe("https://staging.tampiloka.site/api/web-auth/callback");
  expect(getPortalConfig(ISSUER, PORTAL_REDIRECT, false, {
    loginPageUrl: "http://127.0.0.1:3000/auth/sign-in",
  }).webAdminRedirectUri).toBe("http://127.0.0.1:3000/api/web-auth/callback");

  // Without either hint the callback falls back to the portal redirect origin
  // (deterministic for direct getPortalConfig callers and local tests).
  expect(getPortalConfig(ISSUER, PORTAL_REDIRECT).webAdminRedirectUri)
    .toBe("https://app.test/api/web-auth/callback");

  // An explicit redirect must be an https (or loopback http) callback on the
  // exact web-admin path, without credentials, query or fragment.
  for (const invalid of [
    "https://tampiloka.site/other/callback",
    "https://tampiloka.site/api/web-auth/callback?next=/admin",
    "https://tampiloka.site/api/web-auth/callback#frag",
    "http://tampiloka.site/api/web-auth/callback",
    "not-a-url",
  ]) {
    expect(() => getPortalConfig(ISSUER, PORTAL_REDIRECT, false, { webAdminRedirectUrl: invalid }))
      .toThrow("Invalid web admin redirect URI");
  }

  // The registration mirrors tampiloka-app and coexists with the staging CLI.
  const production = getPortalConfig(ISSUER, PORTAL_REDIRECT, false, { loginPageUrl: LOGIN_PAGE });
  const staging = getPortalConfig(ISSUER, PORTAL_REDIRECT, true, { loginPageUrl: LOGIN_PAGE });
  expect(firstPartyClients(production).map((client) => client.clientId))
    .toEqual([PORTAL_CLIENT_ID, "tampiloka-app-native", WEB_ADMIN_CLIENT_ID]);
  expect(firstPartyClients(staging).map((client) => client.clientId))
    .toContain(DEPLOY_CLI_CLIENT_ID);
  const web = firstPartyClients(production).find((client) => client.clientId === WEB_ADMIN_CLIENT_ID);
  expect(web).toMatchObject({
    applicationType: "web",
    redirectUri: WEB_REDIRECT,
    grantTypes: ["authorization_code", "refresh_token"],
    scopes: PORTAL_SCOPES,
    skipConsent: true,
  });
  expect(WEB_ADMIN_SCOPES).toEqual(PORTAL_SCOPES);
});

it("provisions tampiloka-web as a public PKCE client, fails readiness on drift, and keeps staging CLI provisioning intact", async () => {
  const portal = getPortalConfig(ISSUER, PORTAL_REDIRECT, false, { loginPageUrl: LOGIN_PAGE });
  const directory = mkdtempSync(join(tmpdir(), "tampiloka-web-admin-provision-"));
  const { client, db } = createIdentityDb({ url: `file:${join(directory, "identity.db")}` });
  const auth = createIdentityAuth({
    db, secret: "web-admin-provision-test-secret-32-characters!",
    baseURL: ISSUER, issuer: ISSUER, trustedOrigins: [LOGIN_ORIGIN, "https://app.test"], loginPage: LOGIN_PAGE,
  });
  const app = createIdentityApp({ db, auth, portal, trustedOrigins: [LOGIN_ORIGIN, "https://app.test"] });
  const request = (path: string, init?: RequestInit) => app.request(ISSUER + path, init);

  try {
    await bootstrapIdentitySchema(client);
    expect((await request("/ready")).status).toBe(503);
    await provisionPortal(db, portal);
    await provisionPortal(db, portal);
    expect((await request("/ready")).status).toBe(200);

    const [web] = await db.select().from(oauthClient).where(eq(oauthClient.clientId, WEB_ADMIN_CLIENT_ID));
    expect(web).toMatchObject({
      name: "Tampiloka Web Admin",
      applicationType: "web",
      clientSecret: null,
      tokenEndpointAuthMethod: "none",
      requirePKCE: true,
      responseTypes: ["code"],
      grantTypes: ["authorization_code", "refresh_token"],
      scopes: PORTAL_SCOPES,
      skipConsent: true,
      redirectUris: [WEB_REDIRECT],
    });
    expect(web?.disabled).toBeFalsy();
    const [appClient] = await db.select().from(oauthClient).where(eq(oauthClient.clientId, PORTAL_CLIENT_ID));
    expect(appClient).toMatchObject({
      applicationType: "web", clientSecret: null, requirePKCE: true, redirectUris: [PORTAL_REDIRECT],
    });
    expect(await db.select().from(oauthClientResource).where(eq(oauthClientResource.clientId, WEB_ADMIN_CLIENT_ID)))
      .toEqual([expect.objectContaining({ resourceId: ISSUER })]);
    expect(await db.select().from(oauthResource).where(eq(oauthResource.identifier, ISSUER)))
      .toEqual([expect.objectContaining({ allowedScopes: PORTAL_SCOPES })]);

    // Drift on the web client alone fails readiness and re-provisioning.
    await db.update(oauthClient).set({ requirePKCE: false }).where(eq(oauthClient.clientId, WEB_ADMIN_CLIENT_ID));
    expect((await request("/ready")).status).toBe(503);
    await expect(provisionPortal(db, portal)).rejects.toThrow("Existing portal registration differs");
    await db.update(oauthClient).set({ requirePKCE: true }).where(eq(oauthClient.clientId, WEB_ADMIN_CLIENT_ID));
    expect((await request("/ready")).status).toBe(200);

    await db.update(oauthClient).set({ clientSecret: "drifted-secret" }).where(eq(oauthClient.clientId, WEB_ADMIN_CLIENT_ID));
    expect((await request("/ready")).status).toBe(503);
    await db.update(oauthClient).set({ clientSecret: null }).where(eq(oauthClient.clientId, WEB_ADMIN_CLIENT_ID));
    expect((await request("/ready")).status).toBe(200);

    // A different login origin resolves a different web callback: fail closed.
    const mismatched = getPortalConfig(ISSUER, PORTAL_REDIRECT, false, {
      loginPageUrl: "https://other.test/auth/sign-in",
    });
    await expect(provisionPortal(db, mismatched)).rejects.toThrow("Existing portal registration differs");

    // Staging CLI provisioning adds its client without disturbing the web one.
    const stagingPortal = getPortalConfig(ISSUER, PORTAL_REDIRECT, true, { loginPageUrl: LOGIN_PAGE });
    await provisionPortal(db, stagingPortal);
    await provisionPortal(db, stagingPortal);
    expect(await isPortalReady(db, stagingPortal)).toBe(true);
    expect(await isPortalReady(db, portal)).toBe(true);
    expect((await db.select().from(oauthClient).where(eq(oauthClient.clientId, DEPLOY_CLI_CLIENT_ID))).length).toBe(1);
    expect((await db.select().from(oauthClient).where(eq(oauthClient.clientId, WEB_ADMIN_CLIENT_ID))).length).toBe(1);

    // The forms capability survives the 0005 CHECK widening (and re-bootstrap),
    // while unknown capabilities are still rejected by the database.
    const now = new Date();
    await db.insert(user).values({
      id: "web-admin-grant-user", name: "Grant Holder", email: "grant-holder@identity.test",
      emailVerified: true, createdAt: now, updatedAt: now,
    });
    await db.insert(internalAdminGrants).values({ userId: "web-admin-grant-user", capability: "forms" });
    await expect(db.insert(internalAdminGrants).values({ userId: "web-admin-grant-user", capability: "bogus" }))
      .rejects.toThrow();
    await bootstrapIdentitySchema(client);
    await bootstrapIdentitySchema(client);
    expect(await db.select().from(internalAdminGrants).where(eq(internalAdminGrants.userId, "web-admin-grant-user")))
      .toEqual([{ userId: "web-admin-grant-user", capability: "forms" }]);
  } finally {
    client.close();
    rmSync(directory, { recursive: true, force: true });
  }
}, 15_000);

it("completes the tampiloka-web PKCE flow and serves GET /v1/admin/me only to verified operators", async () => {
  const portal = getPortalConfig(ISSUER, PORTAL_REDIRECT, false, { loginPageUrl: LOGIN_PAGE });
  expect(portal.webAdminRedirectUri).toBe(WEB_REDIRECT);
  const directory = mkdtempSync(join(tmpdir(), "tampiloka-web-admin-flow-"));
  const { client, db } = createIdentityDb({ url: `file:${join(directory, "identity.db")}` });
  const auth = createIdentityAuth({
    db, secret: "web-admin-flow-test-secret-at-least-32-bytes!",
    baseURL: ISSUER, issuer: ISSUER, trustedOrigins: [LOGIN_ORIGIN, "https://app.test"], loginPage: LOGIN_PAGE,
  });
  const app = createIdentityApp({ db, auth, portal, trustedOrigins: [LOGIN_ORIGIN, "https://app.test"] });
  const request = (path: string, init?: RequestInit) => app.request(ISSUER + path, init);

  try {
    await bootstrapIdentitySchema(client);
    await provisionPortal(db, portal);

    async function signUp(name: string, email: string) {
      const response = await request("/api/auth/sign-up/email", {
        method: "POST",
        headers: { "content-type": "application/json", origin: LOGIN_ORIGIN },
        body: JSON.stringify({ name, email, password: "sample-passphrase-1234" }),
      });
      expect(response.status).toBe(200);
      const body = await response.json() as { user: { id: string } };
      const cookie = response.headers.getSetCookie().map((value) => value.split(";")[0]).join("; ");
      return { id: body.user.id, cookie };
    }
    async function setVerified(id: string) {
      await db.update(user).set({ emailVerified: true }).where(eq(user.id, id));
    }

    const operator = await signUp("Web Operator", "operator@web-admin.test");
    await setVerified(operator.id);
    await db.insert(internalAdminGrants).values({ userId: operator.id, capability: "forms" });

    const plain = await signUp("Plain User", "plain@web-admin.test");
    await setVerified(plain.id);

    const unverifiedOperator = await signUp("Unverified Operator", "unverified@web-admin.test");
    await db.insert(internalAdminGrants).values({ userId: unverifiedOperator.id, capability: "forms" });

    const credentials = {
      operator: { email: "operator@web-admin.test", password: "sample-passphrase-1234" },
      plain: { email: "plain@web-admin.test", password: "sample-passphrase-1234" },
      unverifiedOperator: { email: "unverified@web-admin.test", password: "sample-passphrase-1234" },
    };

    function authorizeParams(overrides: Record<string, string> = {}) {
      const verifier = randomBytes(32).toString("base64url");
      const params = new URLSearchParams({
        response_type: "code",
        client_id: WEB_ADMIN_CLIENT_ID,
        redirect_uri: WEB_REDIRECT,
        scope: PORTAL_SCOPES.join(" "),
        resource: ISSUER,
        code_challenge: createHash("sha256").update(verifier).digest("base64url"),
        code_challenge_method: "S256",
        state: "web-admin-state",
        ...overrides,
      });
      return { verifier, params };
    }
    async function getCode(creds: { email: string; password: string }) {
      const { verifier, params } = authorizeParams();
      const authorize = await request("/api/auth/oauth2/authorize?" + params);
      expect(authorize.status).toBe(302);
      const signInUrl = new URL(authorize.headers.get("location")!);
      expect(signInUrl.href.split("?")[0]).toBe(LOGIN_PAGE);
      const signIn = await request("/api/auth/sign-in/email", {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/json", origin: LOGIN_ORIGIN },
        body: JSON.stringify({ ...creds, oauth_query: signInUrl.search.slice(1) }),
      });
      expect(signIn.status).toBe(200);
      const callback = new URL((await signIn.json() as { url: string }).url);
      expect(callback.href.split("?")[0]).toBe(WEB_REDIRECT);
      expect(callback.searchParams.get("state")).toBe("web-admin-state");
      expect(callback.searchParams.get("iss")).toBe(ISSUER);
      return { code: callback.searchParams.get("code")!, verifier };
    }
    function exchange(code: string, verifier: string) {
      return request("/api/auth/oauth2/token", {
        method: "POST",
        body: new URLSearchParams({
          client_id: WEB_ADMIN_CLIENT_ID,
          resource: ISSUER,
          grant_type: "authorization_code",
          code,
          redirect_uri: WEB_REDIRECT,
          code_verifier: verifier,
        }),
      });
    }
    async function accessTokenFor(creds: { email: string; password: string }) {
      const { code, verifier } = await getCode(creds);
      const response = await exchange(code, verifier);
      expect(response.status).toBe(200);
      return response.json() as Promise<{ access_token: string; refresh_token: string; id_token: string }>;
    }
    const me = (token?: string, cookie?: string) => request("/v1/admin/me", {
      headers: {
        ...(token ? { authorization: `Bearer ${token}` } : {}),
        ...(cookie ? { cookie } : {}),
      },
    });

    // PKCE is enforced: plain challenges and foreign redirect URIs get no code.
    {
      const { params } = authorizeParams({ code_challenge_method: "plain" });
      const response = await request("/api/auth/oauth2/authorize?" + params);
      expect(response.status).toBe(302);
      const location = new URL(response.headers.get("location")!);
      expect(location.href.split("?")[0]).toBe(WEB_REDIRECT);
      expect(location.searchParams.get("error")).toBeTruthy();
      expect(location.searchParams.has("code")).toBe(false);
    }
    {
      const { params } = authorizeParams({ redirect_uri: PORTAL_REDIRECT });
      const response = await request("/api/auth/oauth2/authorize?" + params);
      const location = new URL(response.headers.get("location")!);
      expect(location.origin).toBe(ISSUER);
      expect(location.searchParams.get("error")).toBe("invalid_redirect");
      expect(location.searchParams.has("code")).toBe(false);
    }
    // A wrong verifier cannot redeem a code.
    {
      const { code } = await getCode(credentials.operator);
      const response = await exchange(code, randomBytes(32).toString("base64url"));
      expect(response.ok).toBe(false);
      expect((await response.json() as { access_token?: string }).access_token).toBeUndefined();
    }

    const operatorTokens = await accessTokenFor(credentials.operator);
    const claims = decodeJwt(operatorTokens.access_token);
    expect([claims.aud].flat()).toContain(ISSUER);
    expect(claims.scope).toContain("tampiloka:workspaces");
    expect(claims.sub).toBe(operator.id);

    const operatorMe = await me(operatorTokens.access_token);
    expect(operatorMe.status).toBe(200);
    expect(operatorMe.headers.get("cache-control")).toBe("no-store");
    expect(await operatorMe.json()).toEqual({
      user: {
        id: operator.id,
        email: "operator@web-admin.test",
        name: "Web Operator",
        emailVerified: true,
      },
      capabilities: ["forms"],
    });
    // The cookie-session path used by the Identity-hosted console also works.
    expect((await me(undefined, operator.cookie)).status).toBe(200);
    // ID tokens are not access tokens, and Bearer stays rejected elsewhere.
    expect((await me(operatorTokens.id_token)).status).toBe(401);
    expect((await request("/v1/admin/access", {
      headers: { authorization: `Bearer ${operatorTokens.access_token}` },
    })).status).toBe(401);
    // A forms-only grant does not widen into directory administration.
    expect((await request("/v1/admin/organizations", {
      method: "POST",
      headers: { "content-type": "application/json", origin: LOGIN_ORIGIN, cookie: operator.cookie },
      body: JSON.stringify({ name: "Denied", slug: "denied" }),
    })).status).toBe(403);

    // Refresh rotation keeps the web-admin session usable.
    const refresh = await request("/api/auth/oauth2/token", {
      method: "POST",
      body: new URLSearchParams({
        client_id: WEB_ADMIN_CLIENT_ID,
        resource: ISSUER,
        grant_type: "refresh_token",
        refresh_token: operatorTokens.refresh_token,
      }),
    });
    expect(refresh.status).toBe(200);
    const refreshed = await refresh.json() as { access_token: string };
    expect((await me(refreshed.access_token)).status).toBe(200);

    const plainTokens = await accessTokenFor(credentials.plain);
    const plainMe = await me(plainTokens.access_token);
    expect(plainMe.status).toBe(403);
    expect(await plainMe.json()).toEqual({ error: "FORBIDDEN" });

    const unverifiedTokens = await accessTokenFor(credentials.unverifiedOperator);
    const unverifiedMe = await me(unverifiedTokens.access_token);
    expect(unverifiedMe.status).toBe(403);
    expect(await unverifiedMe.json()).toEqual({ error: "FORBIDDEN" });
    expect((await me(undefined, unverifiedOperator.cookie)).status).toBe(403);

    const anonymous = await me();
    expect(anonymous.status).toBe(401);
    expect(await anonymous.json()).toEqual({ error: "UNAUTHORIZED" });
    expect((await me("not-a-token")).status).toBe(401);
  } finally {
    client.close();
    rmSync(directory, { recursive: true, force: true });
  }
}, 30_000);
