import { createHash } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it } from "vitest";
import { eq } from "drizzle-orm";
import { decodeJwt } from "jose";
import { createIdentityApp } from "./app.js";
import { createIdentityAuth, getEnabledGoogleProvider } from "./auth.js";
import { bootstrapIdentitySchema } from "./db/bootstrap.js";
import { createIdentityDb } from "./db/index.js";
import { provisionPortal } from "./db/provision.js";
import { oauthClientResource, oauthResource, organizations, serviceDomains, serviceInstances, user } from "./db/schema.js";
import { getPortalConfig, PORTAL_CLIENT_ID, PORTAL_SCOPES } from "./portal.js";

it("turns Google sign-in off when a prior pair of OAuth credentials is retained", () => {
  const retained = { GOOGLE_CLIENT_ID: "sample-app", GOOGLE_CLIENT_SECRET: "sample-secret" };
  expect(getEnabledGoogleProvider({ ...retained, GOOGLE_SIGN_IN_ENABLED: "true" })).toBeDefined();
  expect(getEnabledGoogleProvider({ ...retained, GOOGLE_SIGN_IN_ENABLED: "false" })).toBeUndefined();
  expect(getEnabledGoogleProvider({ ...retained })).toBeUndefined();
});

it("provisions a fresh database and completes first-party PKCE with real OIDC tokens", async () => {
  const portal = getPortalConfig("https://identity.test", "https://app.test/auth/callback");
  const loginPage = "https://studio.test/auth/sign-in";
  const origin = new URL(loginPage).origin;
  const databaseDirectory = mkdtempSync(join(tmpdir(), "tampiloka-portal-test-"));
  const { client, db } = createIdentityDb({ url: `file:${join(databaseDirectory, "identity.db")}` });
  const auth = createIdentityAuth({
    db,
    secret: "test-only-secret-at-least-thirty-two-characters",
    baseURL: portal.issuer,
    issuer: portal.issuer,
    trustedOrigins: [origin, "https://app.test"],
    loginPage,
  });
  const provisioningKey = "test-only-provisioning-key-32-characters";
  const app = createIdentityApp({
    db, auth, portal, trustedOrigins: [origin, "https://app.test"],
    clientLandingDomainSuffixes: ["clients-staging.test"], clientLandingProvisioningKey: provisioningKey,
  });
  const request = (path: string, init?: RequestInit) => app.request(portal.issuer + path, init);
  const tokenRequest = (data: Record<string, string>) => request("/api/auth/oauth2/token", {
    method: "POST",
    body: new URLSearchParams({ client_id: PORTAL_CLIENT_ID, resource: portal.issuer, ...data }),
  });

  try {
    expect((await request("/health")).status).toBe(200);
    expect((await request("/ready")).status).toBe(503);
    await bootstrapIdentitySchema(client);
    expect((await request("/ready")).status).toBe(503);
    await provisionPortal(db, portal);
    await provisionPortal(db, portal);
    await expect(provisionPortal(db, getPortalConfig(portal.issuer, "https://other.test/auth/callback")))
      .rejects.toThrow("Existing portal registration differs");
    expect((await request("/ready")).status).toBe(200);

    const unexpectedResource = "https://unexpected-resource.test";
    await db.insert(oauthResource).values({ id: "test-extra-resource", identifier: unexpectedResource, name: "Unexpected resource" });
    await db.insert(oauthClientResource).values({ id: "test-extra-grant", clientId: PORTAL_CLIENT_ID, resourceId: unexpectedResource });
    expect((await request("/ready")).status).toBe(503);
    await expect(provisionPortal(db, portal)).rejects.toThrow("Existing portal registration differs");
    await db.delete(oauthClientResource).where(eq(oauthClientResource.id, "test-extra-grant"));
    expect((await request("/ready")).status).toBe(200);

    const discovery = await request("/.well-known/openid-configuration");
    expect(discovery.status).toBe(200);
    expect(await discovery.json()).toMatchObject({
      issuer: portal.issuer,
      code_challenge_methods_supported: ["S256"],
    });

    const credentials = { email: "owner@portal.test", password: "sample-passphrase-1234" };
    const signUp = await request("/api/auth/sign-up/email", {
      method: "POST",
      headers: { "content-type": "application/json", origin },
      body: JSON.stringify({ name: "Portal Owner", ...credentials }),
    });
    expect(signUp.status).toBe(200);
    await bootstrapIdentitySchema(client);

    const verifier = "test-verifier-thirty-two-random-bytes-placeholder";
    const state = "portal-state";
    const authorize = await request("/api/auth/oauth2/authorize?" + new URLSearchParams({
      response_type: "code",
      client_id: PORTAL_CLIENT_ID,
      redirect_uri: portal.redirectUri,
      scope: PORTAL_SCOPES.join(" "),
      resource: portal.issuer,
      code_challenge: createHash("sha256").update(verifier).digest("base64url"),
      code_challenge_method: "S256",
      state,
    }));
    expect(authorize.status).toBe(302);
    const signInUrl = new URL(authorize.headers.get("location")!);
    expect(signInUrl.href.split("?")[0]).toBe(loginPage);
    expect(signInUrl.searchParams.has("sig")).toBe(true);

    const signIn = await request("/api/auth/sign-in/email", {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json", origin },
      body: JSON.stringify({ ...credentials, oauth_query: signInUrl.search.slice(1) }),
    });
    expect(signIn.status).toBe(200);
    const continuation = await signIn.json() as { url: string; redirect: boolean };
    expect(continuation.redirect).toBe(true);
    const callback = new URL(continuation.url);
    expect(callback.href.split("?")[0]).toBe(portal.redirectUri);
    expect(callback.searchParams.get("state")).toBe(state);
    expect(callback.searchParams.get("iss")).toBe(portal.issuer);
    const tokenResponse = await tokenRequest({
      grant_type: "authorization_code",
      code: callback.searchParams.get("code")!,
      redirect_uri: portal.redirectUri,
      code_verifier: verifier,
    });
    expect(tokenResponse.status).toBe(200);
    const token = await tokenResponse.json() as { access_token: string; refresh_token: string; id_token: string };
    const claims = decodeJwt(token.access_token);
    expect([claims.aud].flat()).toContain(portal.issuer);
    expect(claims).toMatchObject({
      iss: portal.issuer,
      scope: expect.stringContaining("tampiloka:workspaces"),
    });
    const workspaces = (bearer: string) => request("/v1/me/workspaces", {
      headers: { authorization: `Bearer ${bearer}` },
    });
    expect((await workspaces(token.access_token)).status).toBe(200);
    expect((await workspaces(token.id_token)).status).toBe(401);
    const appWithoutPortal = createIdentityApp({ db, auth, issuer: portal.issuer });
    const withoutPortal = (bearer: string) => appWithoutPortal.request(`${portal.issuer}/v1/me/workspaces`, {
      headers: { authorization: `Bearer ${bearer}` },
    });
    expect((await withoutPortal(token.access_token)).status).toBe(200);
    expect((await withoutPortal(token.id_token)).status).toBe(401);

    const organization = await request("/v1/organizations", {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${token.access_token}` },
      body: JSON.stringify({ name: "Client Project", slug: "client-project" }),
    });
    expect(organization.status).toBe(201);
    const { id: orgId } = await organization.json();
    const projectId = crypto.randomUUID();
    const landingOrigin = "https://project.clients-staging.test";
    const landingPath = `/v1/organizations/${orgId}/client-landings/${projectId}`;
    const deploymentHeaders = {
      authorization: `Bearer ${token.access_token}`,
      "content-type": "application/json",
      "x-tampiloka-landing-key": provisioningKey,
    };
    const planQuery = (origin: string) => "?" + new URLSearchParams({
      origin, serviceType: "cafe", primaryOutletSlug: "utama",
    });
    expect((await request(landingPath + planQuery(landingOrigin), { headers: deploymentHeaders })).status).toBe(403);
    await db.update(user).set({ emailVerified: true }).where(eq(user.id, claims.sub!));
    expect((await request(landingPath + planQuery(landingOrigin), {
      headers: { ...deploymentHeaders, "x-tampiloka-landing-key": "wrong" },
    })).status).toBe(401);
    expect((await request(landingPath + planQuery("https://clients-staging.test"), { headers: deploymentHeaders })).status).toBe(400);
    const otherOrigin = "https://reserved.clients-staging.test";
    await db.insert(serviceInstances).values({
      id: "svc_reserved", organizationId: orgId, serviceType: "cafe", label: "Reserved",
      baseUrl: otherOrigin, createdAt: new Date().toISOString(),
    });
    await db.insert(serviceDomains).values({
      hostname: new URL(otherOrigin).hostname, serviceInstanceId: "svc_reserved", createdAt: new Date().toISOString(),
    });
    expect((await request(landingPath + planQuery(otherOrigin), { headers: deploymentHeaders })).status).toBe(409);
    const legacyOrigin = "https://legacy.clients-staging.test";
    const now = new Date().toISOString();
    await db.insert(organizations).values({
      id: "org_other", slug: "other-client", name: "Other Client", createdAt: now, updatedAt: now,
    });
    await db.insert(serviceInstances).values({
      id: "svc_legacy", organizationId: "org_other", serviceType: "cafe", label: "Legacy",
      baseUrl: "https://%6cEGACY.clients-staging.test./pos", createdAt: now,
    });
    expect((await request(landingPath + planQuery(legacyOrigin), { headers: deploymentHeaders })).status).toBe(409);
    expect((await request(landingPath, {
      method: "PUT", headers: deploymentHeaders,
      body: JSON.stringify({ origin: legacyOrigin, label: "Blocked", outlets: [] }),
    })).status).toBe(409);
    const plan = await request(landingPath + planQuery(landingOrigin), { headers: deploymentHeaders });
    expect(plan.status).toBe(200);
    const planned = await plan.json();
    expect(planned).toMatchObject({
      projectId, organizationId: orgId, origin: landingOrigin, registered: false,
      redirectUri: landingOrigin + "/auth/callback", serviceId: `svc_cafe_${projectId}`,
    });
    const put = async (expectedOutletId: string) => request(landingPath, {
      method: "PUT", headers: deploymentHeaders,
      body: JSON.stringify({
        origin: landingOrigin, label: "Client POS", serviceType: "cafe", expectedOutletId,
        primaryOutletSlug: "utama", outlets: [{ slug: "utama", name: "Utama" }],
      }),
    });
    expect((await put("wrong")).status).toBe(409);
    const deploy = await put(planned.outletId);
    expect(deploy.status).toBe(200);
    expect(await deploy.json()).toEqual({ ...planned, registered: true });
    expect(await (await put(planned.outletId)).json()).toEqual({ ...planned, registered: true });
    const workspace = await (await workspaces(token.access_token)).json();
    expect(workspace.workspaces[0].services).toContainEqual(expect.objectContaining({
      id: planned.serviceId, baseUrl: landingOrigin, serviceType: "cafe",
    }));
    expect(await db.select().from(serviceDomains).where(eq(serviceDomains.hostname, new URL(landingOrigin).hostname)))
      .toEqual([expect.objectContaining({ serviceInstanceId: planned.serviceId })]);

    const landingState = "client-state";
    const userInfo = portal.issuer + "/api/auth/oauth2/userinfo";
    const landingRequest = new URLSearchParams({
      response_type: "code", client_id: planned.clientId, redirect_uri: planned.redirectUri,
      scope: "openid profile", resource: userInfo, state: landingState,
      code_challenge: createHash("sha256").update(verifier).digest("base64url"),
      code_challenge_method: "S256",
    });
    const wrongCallback = new URLSearchParams(landingRequest);
    wrongCallback.set("redirect_uri", landingOrigin + "/other");
    const deniedAuthorization = await request("/api/auth/oauth2/authorize?" + wrongCallback);
    expect(deniedAuthorization.headers.get("location")).not.toContain("sig=");
    const landingAuthorize = await request("/api/auth/oauth2/authorize?" + landingRequest);
    expect(landingAuthorize.status).toBe(302);
    const landingSignInUrl = new URL(landingAuthorize.headers.get("location")!);
    expect(landingSignInUrl.searchParams.has("sig")).toBe(true);
    const landingSignIn = await request("/api/auth/sign-in/email", {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json", origin },
      body: JSON.stringify({ ...credentials, oauth_query: landingSignInUrl.search.slice(1) }),
    });
    const landingCallback = new URL((await landingSignIn.json()).url);
    expect(landingCallback.searchParams.get("state")).toBe(landingState);
    const landingTokenResponse = await tokenRequest({
      client_id: planned.clientId, grant_type: "authorization_code",
      code: landingCallback.searchParams.get("code")!, redirect_uri: planned.redirectUri,
      code_verifier: verifier, resource: userInfo,
    });
    expect(landingTokenResponse.status).toBe(200);
    const profileToken = (await landingTokenResponse.json()).access_token;
    expect((await workspaces(profileToken)).status).toBe(401);
    const profile = await request("/api/auth/oauth2/userinfo", { headers: { authorization: `Bearer ${profileToken}` } });
    expect(profile.status).toBe(200);
    expect(await profile.json()).toMatchObject({ sub: claims.sub, name: "Portal Owner" });

    const refresh = await tokenRequest({ grant_type: "refresh_token", refresh_token: token.refresh_token });
    expect(refresh.status).toBe(200);
    const rotated = await refresh.json() as typeof token;
    expect((await workspaces(rotated.access_token)).status).toBe(200);
    const revoke = await request("/api/auth/oauth2/revoke", {
      method: "POST",
      body: new URLSearchParams({
        client_id: PORTAL_CLIENT_ID,
        token: rotated.refresh_token,
        token_type_hint: "refresh_token",
      }),
    });
    expect(revoke.status).toBe(200);
    expect((await tokenRequest({ grant_type: "refresh_token", refresh_token: rotated.refresh_token })).ok)
      .toBe(false);
  } finally {
    client.close();
    rmSync(databaseDirectory, { recursive: true, force: true });
  }
}, 15_000);
