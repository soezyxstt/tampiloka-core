import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { decodeJwt } from "jose";
import { expect, it, vi } from "vitest";
import { bootstrapIdentitySchema } from "./db/bootstrap.js";
import { createIdentityDb } from "./db/index.js";
import { STAGING_IDENTITY_ISSUER } from "./portal.js";
import { stagingQaEmailOptions } from "./qa-email.js";
import worker, { type WorkerEnv } from "./worker.js";

it("requires the root callback on links sent to the QA mailbox", async () => {
  const mailboxFetch = vi.fn();
  const { emailVerification } = stagingQaEmailOptions(STAGING_IDENTITY_ISSUER, { fetch: mailboxFetch });
  const sendRequest = new Request(STAGING_IDENTITY_ISSUER + "/api/auth/send-verification-email", { method: "POST" });
  const verification = new URL("/api/auth/verify-email", STAGING_IDENTITY_ISSUER);
  verification.searchParams.set("token", "test");
  const user = { email: "qa-owner@tampiloka.invalid" };

  await expect(emailVerification!.sendVerificationEmail({ user, url: verification.href }, sendRequest))
    .rejects.toMatchObject({ status: "FORBIDDEN" });
  expect(mailboxFetch).not.toHaveBeenCalled();
});

it("verifies only allowlisted staging accounts and keeps their password-based sessions", async () => {
  const issuer = STAGING_IDENTITY_ISSUER;
  const studio = "https://staging.tampiloka.site";
  const directory = mkdtempSync(join(tmpdir(), "tampiloka-qa-identity-"));
  const deliveries = new Map<string, string>();
  let delivery = 204;
  let clientAddress = 0;
  const env: WorkerEnv = {
    DATABASE_URL: `file:${join(directory, "identity.db")}`,
    DATABASE_AUTH_TOKEN: "local-test",
    BETTER_AUTH_SECRET: randomBytes(32).toString("base64url"),
    BETTER_AUTH_URL: issuer,
    PORTAL_REDIRECT_URI: "https://app-staging.tampiloka.site/auth/callback",
    TRUSTED_ORIGINS: studio,
    QA_MAILBOX: {
      async fetch(url, init) {
        expect(url).toBe("https://qa-mailbox.internal/messages");
        expect(init.method).toBe("POST");
        expect(init.redirect).toBe("manual");
        expect(new Headers(init.headers).get("content-type")).toBe("application/json");
        if (delivery === 0) throw new Error("Downstream binding failure");
        if (delivery !== 204) return new Response("Downstream error details", { status: delivery });
        const { recipient, verificationUrl } = JSON.parse(String(init.body));
        deliveries.set(recipient, verificationUrl);
        return new Response(null, { status: 204 });
      },
    },
  };
  const { client } = createIdentityDb({ url: env.DATABASE_URL });
  const request = (path: string | URL, body?: object, cookie?: string, settings = env) => {
    const url = new URL(path, settings.BETTER_AUTH_URL);
    const headers = new Headers({ "cf-connecting-ip": `192.0.2.${++clientAddress}` });
    if (cookie) headers.set("cookie", cookie);
    if (body) {
      headers.set("origin", settings.BETTER_AUTH_URL);
      headers.set("content-type", "application/json");
    }
    const req = new Request(url, {
      headers, redirect: "error", ...(body && { method: "POST", body: JSON.stringify(body) }),
    });
    Object.defineProperty(req, "cf", { value: { colo: "SJC" } });
    return worker.fetch(req, settings);
  };
  const signUp = (email: string, password: string) => request("/api/auth/sign-up/email", {
    email, password, name: "Test Fixture",
  });
  const resend = (email: string, callbackURL?: string, settings = env) =>
    request("/api/auth/send-verification-email", { email, callbackURL }, undefined, settings);
  const signIn = (email: string, password: string) => request("/api/auth/sign-in/email", { email, password });
  const cookieFrom = (response: Response) =>
    response.headers.getSetCookie().map((value) => value.split(";")[0]).join("; ");
  const invalid = "qa-other@tampiloka.invalid";
  const real = "existing@example.test";

  try {
    await bootstrapIdentitySchema(client);
    for (const email of [invalid, real]) {
      const signUpResult = await signUp(email, randomBytes(24).toString("base64url"));
      expect(signUpResult.status).toBe(200);
      expect(Boolean(cookieFrom(signUpResult))).toBe(true);
      expect((await signUpResult.json()).user.emailVerified).toBe(false);
      const disabled = await resend(email);
      expect(disabled.status).toBe(400);
      expect((await disabled.json()).code).toBe("VERIFICATION_EMAIL_NOT_ENABLED");
    }

    for (const role of ["owner", "cashier", "outside"]) {
      const email = `qa-${role}@tampiloka.invalid`;
      const password = randomBytes(24).toString("base64url");
      const signUpResult = await signUp(email, password);
      expect(signUpResult.status).toBe(200);
      expect((await signUpResult.json()).user.emailVerified).toBe(false);
      expect(deliveries.has(email)).toBe(false);

      if (role === "owner") {
        expect((await resend(email.toUpperCase())).status).toBe(400);
        expect((await resend(email, studio + "/auth/callback")).status).toBe(400);
        expect((await resend(email, "//elsewhere.test")).status).toBe(400);
        expect((await request("https://untrusted.test/api/auth/send-verification-email", { email })).status).toBe(403);
        expect((await resend(email, undefined, { ...env, QA_MAILBOX: undefined })).status).toBe(400);
        expect((await resend(email, undefined, { ...env, BETTER_AUTH_URL: "https://auth.tampiloka.site" })).status).toBe(400);

        for (const failure of [302, 502, 0]) {
          delivery = failure;
          const failed = await resend(email);
          expect(failed.status).toBe(503);
          expect((await failed.json()).message).toBe("QA verification delivery unavailable");
          expect(deliveries.size).toBe(0);
        }
        delivery = 204;
        expect((await (await signIn(email, password)).json()).user.emailVerified).toBe(false);
      }

      const sent = await resend(email);
      expect(sent.status).toBe(200);
      expect(await sent.json()).toEqual({ status: true });
      const generatedLink = new URL(deliveries.get(email) ?? issuer);
      const verificationEndpoint = issuer + "/api/auth/verify-email";
      expect(generatedLink.origin + generatedLink.pathname).toBe(verificationEndpoint);
      expect(generatedLink.searchParams.getAll("callbackURL")).toEqual(["/"]);
      expect(generatedLink.searchParams.getAll("token").length).toBe(1);
      const token = generatedLink.searchParams.get("token")!;
      const { email: signedEmail, iat, exp } = decodeJwt(token);
      expect(signedEmail).toBe(email);
      expect(exp! - iat!).toBe(600);

      // The sandbox operator reconstructs the verification URL with only the original token.
      const verification = new URL(verificationEndpoint);
      verification.searchParams.set("token", token);

      if (role === "owner") {
        for (const callbackURL of [studio + "/auth/callback", "//elsewhere.test", ""]) {
          const changedCallback = new URL(verification);
          changedCallback.searchParams.set("callbackURL", callbackURL);
          const denied = await request(changedCallback);
          expect(denied.status).toBe(400);
          expect(denied.headers.has("location")).toBe(false);
        }

        const duplicateCallback = new URL(generatedLink);
        duplicateCallback.searchParams.append("callbackURL", "/");
        expect((await request(duplicateCallback)).status).toBe(400);

        const duplicateToken = new URL(verification);
        duplicateToken.searchParams.append("token", token);
        expect((await request(duplicateToken)).status).toBe(400);

        const unknownParam = new URL(verification);
        unknownParam.searchParams.set("callbackUrl", "/");
        expect((await request(unknownParam)).status).toBe(400);

        const emptyToken = new URL(verification);
        emptyToken.searchParams.set("token", "");
        expect((await request(emptyToken)).status).toBe(400);

        const wrongOrigin = new URL(verification);
        wrongOrigin.hostname = "untrusted.test";
        expect((await request(wrongOrigin)).status).toBe(403);

        const invalidToken = new URL(verification);
        invalidToken.searchParams.set("token", "invalid");
        const invalidResponse = await request(invalidToken);
        expect(invalidResponse.status).toBe(401);
        expect((await invalidResponse.json()).code).toBe("INVALID_TOKEN");

        vi.setSystemTime(new Date((exp! + 1) * 1000));
        try {
          const expired = await request(verification);
          expect(expired.status).toBe(401);
          expect((await expired.json()).code).toBe("TOKEN_EXPIRED");
        } finally {
          vi.useRealTimers();
        }
        expect((await (await signIn(email, password)).json()).user.emailVerified).toBe(false);
      }

      const verified = await request(verification);
      expect(verified.status).toBe(200);
      expect(await verified.json()).toMatchObject({ status: true });
      expect(verified.headers.has("location")).toBe(false);
      expect(verified.headers.get("cache-control")).toBe("no-store");
      expect(verified.headers.get("referrer-policy")).toBe("no-referrer");
      expect(verified.headers.has("set-cookie")).toBe(false);

      const loggedIn = await signIn(email, password);
      expect(loggedIn.status).toBe(200);
      const cookie = cookieFrom(loggedIn);
      expect(Boolean(cookie)).toBe(true);
      const session = await request("/api/auth/get-session", undefined, cookie);
      expect((await session.json()).user).toMatchObject({ email, emailVerified: true });

      if (role === "owner") {
        const organization = await request("/v1/organizations", { name: "QA Fixture", slug: "qa-fixture" }, cookie);
        expect(organization.status).toBe(201);
        const { id, ownerRoleAssignmentId } = await organization.json();
        expect(typeof ownerRoleAssignmentId).toBe("string");
        const workspaces = await request("/v1/me/workspaces", undefined, cookie);
        expect((await workspaces.json()).workspaces).toContainEqual(expect.objectContaining({
          organization: expect.objectContaining({ id }),
          primaryRole: "owner",
        }));
      }
    }

    expect([...deliveries.keys()]).toEqual([
      "qa-owner@tampiloka.invalid", "qa-cashier@tampiloka.invalid", "qa-outside@tampiloka.invalid",
    ]);
  } finally {
    client.close();
    rmSync(directory, { recursive: true, force: true });
  }
}, 20_000);
