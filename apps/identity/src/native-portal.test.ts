import { createHash } from "node:crypto";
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
import { oauthClient } from "./db/schema.js";
import { getPortalConfig, NATIVE_CLIENT_ID, NATIVE_REDIRECT_URI, NATIVE_WEBVIEW_ORIGINS, WORKSPACE_SCOPE } from "./portal.js";

it("authenticates the first-party native PKCE client and accepts only exact WebView origins", async () => {
  const directory = mkdtempSync(join(tmpdir(), "tampiloka-native-oidc-"));
  const { client, db } = createIdentityDb({ url: `file:${join(directory, "identity.db")}` });
  try {
    const portal = getPortalConfig("https://identity.test", "https://app.test/auth/callback");
    const loginPage = "https://studio.test/auth/sign-in";
    const webOrigin = new URL(loginPage).origin;
    const trustedOrigins = [webOrigin];
    const auth = createIdentityAuth({ db, baseURL: portal.issuer, issuer: portal.issuer, loginPage, trustedOrigins,
      secret: "local-native-test-only-secret-at-least-32-bytes" });
    const app = createIdentityApp({ db, auth, portal, trustedOrigins });
    const request = (path: string, init?: RequestInit) => app.request(portal.issuer + path, init);
    await bootstrapIdentitySchema(client);
    await provisionPortal(db, portal);
    const clientRecord = await db.select().from(oauthClient).where(eq(oauthClient.clientId, NATIVE_CLIENT_ID));
    expect(clientRecord).toHaveLength(1);
    expect(clientRecord[0]).toMatchObject({ applicationType: "native", clientSecret: null,
      requirePKCE: true, redirectUris: [NATIVE_REDIRECT_URI] });

    await db.update(oauthClient).set({ redirectUris: [NATIVE_REDIRECT_URI, "tampiloka://auth/start"] })
      .where(eq(oauthClient.clientId, NATIVE_CLIENT_ID));
    expect((await request("/ready")).status).toBe(503);
    await expect(provisionPortal(db, portal)).rejects.toThrow("Existing portal registration differs");
    await db.update(oauthClient).set({ redirectUris: [NATIVE_REDIRECT_URI] })
      .where(eq(oauthClient.clientId, NATIVE_CLIENT_ID));
    expect((await request("/ready")).status).toBe(200);
    await client.execute("DELETE FROM identity_migrations WHERE version = '0002_internal_admin'");
    expect((await request("/ready")).status).toBe(503);
    await bootstrapIdentitySchema(client);
    expect((await request("/ready")).status).toBe(200);

    const preflight = (origin: string) => request("/api/auth/oauth2/token", {
      method: "OPTIONS",
      headers: { origin, "access-control-request-method": "POST", "access-control-request-headers": "content-type" },
    });
    for (const origin of NATIVE_WEBVIEW_ORIGINS) {
      const response = await preflight(origin);
      expect(response.status).toBe(204);
      expect(response.headers.get("access-control-allow-origin")).toBe(origin);
      expect(response.headers.get("access-control-allow-credentials")).toBeNull();
    }
    expect((await preflight("https://unlisted.test")).headers.get("access-control-allow-origin")).toBeFalsy();
    expect((await preflight("null")).headers.get("access-control-allow-origin")).toBeFalsy();

    const credentials = { email: "native-user@test.test", password: "test-passphrase-1234" };
    const signUp = await request("/api/auth/sign-up/email", {
      method: "POST",
      headers: { origin: webOrigin, "content-type": "application/json" },
      body: JSON.stringify({ name: "Native User", ...credentials }),
    });
    expect(signUp.status).toBe(200);
    const cookie = signUp.headers.get("set-cookie")!.split(";")[0]!;
    expect((await request("/v1/me/workspaces", { headers: { cookie } })).status).toBe(200);
    for (const origin of NATIVE_WEBVIEW_ORIGINS) {
      expect((await request("/v1/me/workspaces", { headers: { origin, cookie } })).status).toBe(401);
      const session = await request("/api/auth/get-session", { headers: { origin, cookie } });
      expect(session.status).toBe(403);
      expect(session.headers.get("access-control-allow-origin")).toBeNull();
    }

    const verifier = "sample-native-code-verifier-for-scripted-PKCE";
    const state = "native-state";
    const authorization = new URLSearchParams({
      response_type: "code",
      client_id: NATIVE_CLIENT_ID,
      redirect_uri: NATIVE_REDIRECT_URI,
      scope: `openid offline_access ${WORKSPACE_SCOPE}`,
      resource: portal.issuer,
      code_challenge: createHash("sha256").update(verifier).digest("base64url"),
      code_challenge_method: "S256",
      state,
    });
    const authorizationPath = "/api/auth/oauth2/authorize?";
    const retryLink = new URLSearchParams(authorization);
    retryLink.set("redirect_uri", "tampiloka://auth/start");
    const rejected = await request(authorizationPath + retryLink);
    const redirectError = new URL(rejected.headers.get("location")!);
    expect(redirectError.origin).toBe(portal.issuer);
    expect(redirectError.searchParams.get("error")).toBe("invalid_redirect");

    const authorize = await request(authorizationPath + authorization);
    const signInUrl = new URL(authorize.headers.get("location")!);
    expect(`${signInUrl.origin}${signInUrl.pathname}`).toBe(loginPage);

    const signIn = await request("/api/auth/sign-in/email", {
      method: "POST",
      headers: { origin: webOrigin, "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify({ ...credentials, oauth_query: signInUrl.search.slice(1) }),
    });
    expect(signIn.status).toBe(200);
    const callback = new URL((await signIn.json() as { url: string }).url);
    expect(callback.href.split("?")[0]).toBe(NATIVE_REDIRECT_URI);
    expect(callback.searchParams.get("state")).toBe(state);
    expect(callback.searchParams.get("iss")).toBe(portal.issuer);

    const nativeOrigin = "capacitor://localhost";
    const tokenRequest = (params: Record<string, string>) => request("/api/auth/oauth2/token", {
      method: "POST",
      headers: { origin: nativeOrigin, "sec-fetch-site": "cross-site", "sec-fetch-mode": "cors" },
      body: new URLSearchParams({ client_id: NATIVE_CLIENT_ID, resource: portal.issuer, ...params }),
    });
    const exchange = await tokenRequest({
      grant_type: "authorization_code", code: callback.searchParams.get("code")!,
      redirect_uri: NATIVE_REDIRECT_URI, code_verifier: verifier,
    });
    expect(exchange.status).toBe(200);
    expect(exchange.headers.get("access-control-allow-origin")).toBe(nativeOrigin);
    const tokens = await exchange.json() as { access_token: string; refresh_token: string };
    expect([decodeJwt(tokens.access_token).aud].flat()).toContain(portal.issuer);
    const refresh = await tokenRequest({ grant_type: "refresh_token", refresh_token: tokens.refresh_token });
    expect(refresh.status).toBe(200);
    const accessToken = (await refresh.json() as typeof tokens).access_token;
    for (const [path, method] of [
      ["/v1/native/orders", "GET"],
      ["/v1/native/devices", "POST"],
      ["/v1/native/devices/b5b37b18-e1a9-48b6-b50d-6a5a98ce5686", "DELETE"],
    ]) {
      const check = await request(path, { method: "OPTIONS", headers: {
        origin: nativeOrigin, "access-control-request-method": method,
        "access-control-request-headers": "authorization,content-type",
      } });
      expect(check.status).toBe(204);
      expect(check.headers.get("access-control-allow-origin")).toBe(nativeOrigin);
      expect(check.headers.has("access-control-allow-credentials")).toBe(false);
      expect((await request(path, { method, headers: { origin: nativeOrigin } })).status).toBe(401);
    }
    const feed = "/v1/native/orders?orgId=unknown&outletId=unknown&serviceId=unknown";
    expect((await request(feed, { headers: { origin: nativeOrigin, authorization: `Bearer ${accessToken}` } })).status).toBe(403);
    expect((await request(feed, { headers: { origin: nativeOrigin, authorization: `Bearer ${accessToken}`, cookie: "session=fixture" } })).status).toBe(401);
    expect((await request("/v1/native/orders", { method: "POST", headers: { origin: nativeOrigin } })).status).toBe(403);
    const workspaces = await request("/v1/me/workspaces", { headers: {
      origin: nativeOrigin,
      authorization: `Bearer ${accessToken}`,
    } });
    expect(workspaces.status).toBe(200);
    expect(workspaces.headers.get("access-control-allow-origin")).toBe(nativeOrigin);

    const createdOrg = await request("/v1/organizations", {
      method: "POST",
      headers: { origin: webOrigin, cookie, "content-type": "application/json" },
      body: JSON.stringify({ name: "Native test organization", slug: "native-test-org" }),
    });
    expect(createdOrg.status).toBe(201);
    const { id: orgId } = await createdOrg.json() as { id: string };
    const feedbackPath = `/v1/organizations/${orgId}/feedback`;
    const feedbackPreflight = await request(feedbackPath, {
      method: "OPTIONS",
      headers: {
        origin: nativeOrigin,
        "access-control-request-method": "POST",
        "access-control-request-headers": "authorization,content-type",
      },
    });
    expect(feedbackPreflight.status).toBe(204);
    expect(feedbackPreflight.headers.get("access-control-allow-origin")).toBe(nativeOrigin);
    expect(feedbackPreflight.headers.get("access-control-allow-credentials")).toBeNull();
    const feedback = (headers: Record<string, string>) => request(feedbackPath, {
      method: "POST",
      headers: { origin: nativeOrigin, "content-type": "application/json", ...headers },
      body: JSON.stringify({ source: "mobile", message: "Feedback from the first-party native client." }),
    });
    expect((await feedback({})).status).toBe(401);
    expect((await feedback({ cookie, authorization: `Bearer ${accessToken}` })).status).toBe(401);
    const receipt = await feedback({ authorization: `Bearer ${accessToken}` });
    expect(receipt.status).toBe(201);
    expect(receipt.headers.get("access-control-allow-origin")).toBe(nativeOrigin);
    expect((await request(feedbackPath, {
      headers: { origin: nativeOrigin, authorization: `Bearer ${accessToken}` },
    })).status).toBe(403);
  } finally {
    client.close();
    rmSync(directory, { recursive: true, force: true });
  }
}, 15_000);
