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
import { oauthClient, roleAssignments, user } from "./db/schema.js";
import { DEPLOY_CLI_CLIENT_ID, getPortalConfig, STAGING_IDENTITY_ISSUER, WORKSPACE_SCOPE } from "./portal.js";
import worker, { type WorkerEnv } from "./worker.js";

it("issues a staging deploy token through signed pages and S256, and checks live organization access", async () => {
  const issuer = "https://identity.test";
  const studio = "https://studio.test";
  const redirectUri = "http://127.0.0.1:45219/oauth/callback";
  const portal = getPortalConfig(issuer, "https://app.test/auth/callback", true);
  const productionPortal = getPortalConfig(issuer, portal.redirectUri);
  const secret = randomBytes(32).toString("base64url");
  const provisioningKey = randomBytes(32).toString("base64url");
  const directory = mkdtempSync(join(tmpdir(), "tampiloka-cli-pkce-"));
  const { db, client } = createIdentityDb({ url: `file:${join(directory, "identity.db")}` });
  const auth = createIdentityAuth({
    db, secret, baseURL: issuer, issuer, loginPage: studio + "/auth/sign-in", consentPage: studio + "/auth/consent", quiet: true,
  });
  const app = createIdentityApp({
    db, auth, portal, interactiveAuth: { secret, googleEnabled: false, consentPage: studio + "/auth/consent" },
    clientLandingDomainSuffixes: ["clients-staging.test"], clientLandingProvisioningKey: provisioningKey,
  });
  const request = (path: string, init?: RequestInit) => app.request(new URL(path, issuer).href, init);
  const verifier = randomBytes(32).toString("base64url");
  const state = randomBytes(32).toString("base64url");
  const parameters = new URLSearchParams({
    response_type: "code", client_id: DEPLOY_CLI_CLIENT_ID, redirect_uri: redirectUri,
    scope: WORKSPACE_SCOPE, resource: issuer, state, prompt: "consent",
    code_challenge: createHash("sha256").update(verifier).digest("base64url"), code_challenge_method: "S256",
  });
  const credentials = { email: "owner@cli.test", password: randomBytes(24).toString("base64url") };
  const submit = (url: string, fields: Record<string, string>, headers = {}) => request(url, {
    method: "POST", headers: { origin: issuer, ...headers }, body: new URLSearchParams(fields),
  });
  const token = (code: string, codeVerifier = verifier) => request("/api/auth/oauth2/token", {
    method: "POST",
    body: new URLSearchParams({
      client_id: DEPLOY_CLI_CLIENT_ID, grant_type: "authorization_code", redirect_uri: redirectUri,
      code, code_verifier: codeVerifier, resource: issuer,
    }),
  });
  const location = (response: Response, path: string) => {
    const next = new URL(response.headers.get("location") || issuer);
    expect(next.origin + next.pathname, "redirect destination").toBe(studio + "/auth" + path);
    // The staging web Worker redirects the browser to Identity.
    return new URL(path + next.search, issuer);
  };

  try {
    await bootstrapIdentitySchema(client);
    await provisionPortal(db, productionPortal);
    expect((await db.select().from(oauthClient).where(eq(oauthClient.clientId, DEPLOY_CLI_CLIENT_ID))).length).toBe(0);
    expect((await request("/ready")).status).toBe(503);
    await provisionPortal(db, portal);
    await provisionPortal(db, portal);
    expect((await request("/ready")).status).toBe(200);
    expect((await request("/sign-in")).headers.get("location")).toBe("https://app.test/auth/start");

    const providerErrorPage = issuer + "/api/auth/error";
    for (const { name, invalid, destination, error } of [
      {
        name: "different callback host",
        invalid: { redirect_uri: redirectUri.replace("127.0.0.1", "localhost") },
        destination: providerErrorPage,
        error: "invalid_redirect",
      },
      {
        name: "different callback path",
        invalid: { redirect_uri: redirectUri + "/other" },
        destination: providerErrorPage,
        error: "invalid_redirect",
      },
      {
        name: "extra scope",
        invalid: { scope: WORKSPACE_SCOPE + " offline_access" },
        destination: redirectUri,
        error: "invalid_scope",
      },
      {
        name: "plain PKCE",
        invalid: { code_challenge_method: "plain" },
        destination: redirectUri,
        error: "invalid_request",
      },
    ]) {
      const params = new URLSearchParams({ ...Object.fromEntries(parameters), ...invalid });
      const response = await request("/api/auth/oauth2/authorize?" + params);
      expect(response.status, name).toBe(302);
      const next = new URL(response.headers.get("location") ?? issuer);
      expect(next.origin + next.pathname, name).toBe(destination);
      expect(next.searchParams.get("error"), name).toBe(error);
      expect(next.searchParams.has("code"), name).toBe(false);
      if (destination === redirectUri) {
        expect(next.searchParams.get("state") === state, name).toBe(true);
      }
    }
    expect((await request("/api/auth/sign-up/email", {
      method: "POST", headers: { origin: issuer, "Content-Type": "application/json" },
      body: JSON.stringify({ name: "Test Owner", ...credentials }),
    })).status).toBe(200);

    const begin = await request("/api/auth/oauth2/authorize?" + parameters);
    const signIn = location(begin, "/sign-in");
    const signInPage = await request(signIn.href);
    expect(signInPage.status).toBe(200);
    expect(signInPage.headers.get("referrer-policy")).toBe("strict-origin");
    const altered = new URL(signIn);
    altered.searchParams.set("redirect_uri", "https://elsewhere.test/oauth/callback");
    expect((await request(altered.href)).status).toBe(400);
    expect((await submit(signIn.href, credentials, { origin: "https://elsewhere.test" })).status).toBe(403);
    expect((await submit(signIn.href, credentials, { origin: "null" })).status).toBe(403);
    const signedIn = await submit(signIn.href, credentials);
    expect(signedIn.status).toBe(303);
    expect(signedIn.headers.get("referrer-policy")).toBe("no-referrer");
    const consent = location(signedIn, "/consent");
    const cookie = signedIn.headers.getSetCookie().map(value => value.split(";")[0]).join("; ");
    expect(Boolean(cookie)).toBe(true);
    expect((await request(consent.href)).status).toBe(401);
    const consentPage = await request(consent.href, { headers: { cookie } });
    expect(consentPage.status).toBe(200);
    expect((await consentPage.text()).includes("Tampiloka CLI Staging")).toBe(true);
    expect(consentPage.headers.get("cache-control")).toBe("no-store");
    expect(consentPage.headers.get("referrer-policy")).toBe("strict-origin");
    expect((await submit(consent.href, { action: "allow" }, { cookie, origin: "null" })).status).toBe(403);
    const denied = await submit(consent.href, { action: "deny" }, { cookie });
    expect(denied.headers.get("referrer-policy")).toBe("no-referrer");
    const deniedCallback = new URL(denied.headers.get("location") ?? issuer);
    expect(deniedCallback.searchParams.get("error")).toBe("access_denied");
    expect(deniedCallback.searchParams.get("state") === state).toBe(true);

    async function authorize() {
      const prompt = await request("/api/auth/oauth2/authorize?" + parameters, { headers: { cookie } });
      const allowed = await submit(location(prompt, "/consent").href, { action: "allow" }, { cookie });
      expect(allowed.status).toBe(303);
      const callback = new URL(allowed.headers.get("location") ?? issuer);
      expect(callback.origin + callback.pathname).toBe(redirectUri);
      expect(callback.searchParams.get("state") === state).toBe(true);
      return callback.searchParams.get("code") ?? "";
    }

    expect((await token(await authorize(), randomBytes(32).toString("base64url"))).ok).toBe(false);
    const code = await authorize();
    const exchange = await token(code);
    expect(exchange.status).toBe(200);
    const result = await exchange.json();
    expect(typeof result.access_token).toBe("string");
    expect(result.refresh_token).toBeUndefined();
    expect(result.id_token).toBeUndefined();
    expect(result.scope).toBe(WORKSPACE_SCOPE);
    expect(result.expires_in).toBeLessThanOrEqual(900);
    expect((await token(code)).ok).toBe(false);
    const { sub } = decodeJwt(result.access_token);
    const headers = { authorization: "Bearer " + result.access_token, "Content-Type": "application/json" };
    const createOrg = await request("/v1/organizations", {
      method: "POST", headers, body: JSON.stringify({ name: "Test Client", slug: "test-client" }),
    });
    expect(createOrg.status).toBe(201);
    const { id } = await createOrg.json();
    const landing = `/v1/organizations/${id}/client-landings/${crypto.randomUUID()}?origin=https://client.clients-staging.test`;
    const inspect = () => request(landing, { headers: { ...headers, "x-tampiloka-landing-key": provisioningKey } });
    expect((await inspect()).status).toBe(403);
    await db.update(user).set({ emailVerified: true }).where(eq(user.id, sub!));
    expect((await inspect()).status).toBe(200);
    await db.update(roleAssignments).set({ role: "admin" }).where(eq(roleAssignments.userId, sub!));
    expect((await inspect()).status).toBe(200);
    await db.update(roleAssignments).set({ revokedAt: new Date().toISOString() }).where(eq(roleAssignments.userId, sub!));
    expect((await inspect()).status).toBe(403);
  } finally {
    client.close();
    rmSync(directory, { recursive: true, force: true });
  }
}, 15_000);

it("rate limits the staging sign-in form by the trusted Cloudflare client IP", async () => {
  const issuer = STAGING_IDENTITY_ISSUER;
  const directory = mkdtempSync(join(tmpdir(), "tampiloka-cli-rate-limit-"));
  const env: WorkerEnv = {
    DATABASE_URL: `file:${join(directory, "identity.db")}`,
    DATABASE_AUTH_TOKEN: "local-test",
    BETTER_AUTH_SECRET: randomBytes(32).toString("base64url"),
    BETTER_AUTH_URL: issuer,
    PORTAL_REDIRECT_URI: "https://app.test/auth/callback",
  };
  const { db, client } = createIdentityDb({ url: env.DATABASE_URL });

  try {
    await bootstrapIdentitySchema(client);
    await provisionPortal(db, getPortalConfig(issuer, env.PORTAL_REDIRECT_URI, true));
    const params = new URLSearchParams({
      response_type: "code", client_id: DEPLOY_CLI_CLIENT_ID,
      redirect_uri: "http://127.0.0.1:45219/oauth/callback", scope: WORKSPACE_SCOPE,
      resource: issuer, state: randomBytes(32).toString("base64url"),
      code_challenge: randomBytes(32).toString("base64url"), code_challenge_method: "S256",
    });
    const begin = await worker.fetch(new Request(issuer + "/api/auth/oauth2/authorize?" + params), env);
    expect(begin.status).toBe(302);
    const form = new URL(begin.headers.get("location") ?? "/", issuer);
    expect(form.pathname).toBe("/sign-in");

    const credentials = { email: "missing@cli.test", password: "invalid-test-password" };
    const submit = (ip: string, forwarded: string, ingress: "edge" | "worker" | "untrusted" = "edge") => {
      const request = new Request(form, {
        method: "POST",
        headers: {
          origin: issuer,
          "cf-connecting-ip": ip,
          "x-forwarded-for": forwarded,
          "x-real-ip": forwarded,
          ...(ingress === "worker" && { "cf-worker": "tampiloka.site" }),
        },
        body: new URLSearchParams(credentials),
      });
      if (ingress !== "untrusted") Object.defineProperty(request, "cf", { value: { colo: "SJC" } });
      return worker.fetch(request, env);
    };
    const expectLimited = (response: Response) => {
      expect(response.status).toBe(429);
      expect(Number(response.headers.get("retry-after"))).toBeGreaterThan(0);
      expect(response.headers.get("cache-control")).toBe("no-store");
    };

    for (let attempt = 1; attempt <= 3; attempt++) {
      expect((await submit("203.0.113.10", `198.51.100.${attempt}`)).status).toBe(401);
    }
    expectLimited(await submit("203.0.113.10", "198.51.100.4"));
    expect((await submit("203.0.113.11", "198.51.100.4")).status).toBe(401);

    // Neither plain requests nor Worker subrequests can supply the client IP.
    expect((await submit("203.0.113.10", "198.51.100.5", "untrusted")).status).toBe(401);
    expect((await submit("203.0.113.10", "198.51.100.6", "worker")).status).toBe(401);
    expect((await submit("203.0.113.12", "198.51.100.7", "untrusted")).status).toBe(401);
    expectLimited(await submit("203.0.113.13", "198.51.100.8", "worker"));

    const direct = new Request(issuer + "/api/auth/sign-in/email", {
      method: "POST",
      headers: {
        origin: issuer, "Content-Type": "application/json", "cf-connecting-ip": "203.0.113.11",
      },
      body: JSON.stringify(credentials),
    });
    expect((await worker.fetch(direct, env)).status).toBe(429);
  } finally {
    client.close();
    rmSync(directory, { recursive: true, force: true });
  }
}, 15_000);
