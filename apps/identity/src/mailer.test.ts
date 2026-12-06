import { createHash, randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { createIdentityApp } from "./app.js";
import { createIdentityAuth } from "./auth.js";
import { bootstrapIdentitySchema } from "./db/bootstrap.js";
import { createIdentityDb } from "./db/index.js";
import { provisionPortal } from "./db/provision.js";
import { createTransactionalMailer, type MailFetch } from "./mailer.js";
import { DEPLOY_CLI_CLIENT_ID, getPortalConfig, STAGING_IDENTITY_ISSUER, WORKSPACE_SCOPE } from "./portal.js";

const TEST_KEY = "re_test_key_must_never_leak";
const FROM = "Tampiloka <no-reply@example.test>";

interface SentEmail {
  endpoint: string;
  from: unknown;
  to: string[];
  subject: string;
  html: string;
  text: string;
  auth: string | null;
}

function linkFrom(html: string): string {
  const match = /href="([^"]+)"/.exec(html);
  if (!match?.[1]) throw new Error("email link missing");
  return match[1].replaceAll("&amp;", "&");
}

function fakeResend(sent: SentEmail[]): MailFetch {
  return async (input, init) => {
    const body = JSON.parse(String(init.body)) as SentEmail;
    sent.push({
      endpoint: input,
      from: body.from,
      to: body.to,
      subject: body.subject,
      html: body.html,
      text: body.text,
      auth: new Headers(init.headers).get("authorization"),
    });
    return Response.json({ id: "test-message-id" });
  };
}

describe("transactional mailer", () => {
  it("fails closed when neither QA mailbox nor Resend is configured", async () => {
    const mailer = createTransactionalMailer({ baseURL: "https://auth.example.test" });
    expect(mailer.isConfigured()).toBe(false);

    const verificationError = await mailer.sendVerificationEmail({
      user: { email: "person@example.test" },
      url: "https://auth.example.test/api/auth/verify-email?token=secret-token",
    }).catch((error: unknown) => error);
    expect(String(verificationError)).toContain("Email delivery isn't configured");
    expect(String(verificationError)).not.toContain("secret-token");

    const resetError = await mailer.sendResetPassword({
      user: { email: "person@example.test" },
      url: "https://auth.example.test/reset-password/token",
      token: "secret-token",
    }).catch((error: unknown) => error);
    expect(String(resetError)).toContain("Email delivery isn't configured");
    expect(String(resetError)).not.toContain("secret-token");
  });

  it("sends verification and reset emails through the Resend HTTPS API", async () => {
    const sent: SentEmail[] = [];
    const mailer = createTransactionalMailer({
      baseURL: "https://auth.example.test",
      resendApiKey: TEST_KEY,
      emailFrom: FROM,
      fetchFn: fakeResend(sent),
    });
    expect(mailer.isConfigured()).toBe(true);

    await mailer.sendVerificationEmail({
      user: { email: "person@example.test" },
      url: "https://auth.example.test/api/auth/verify-email?token=tok123&callbackURL=%2F",
    });
    expect(sent).toHaveLength(1);
    expect(sent[0]!.endpoint).toBe("https://api.resend.com/emails");
    expect(sent[0]!.auth).toBe(`Bearer ${TEST_KEY}`);
    expect(sent[0]!.from).toBe(FROM);
    expect(sent[0]!.to).toEqual(["person@example.test"]);
    expect(sent[0]!.html).toContain("token=tok123");

    // The reset link is rebuilt on the Identity origin from the token; the
    // Better Auth callback URL is never emailed to the user.
    await mailer.sendResetPassword({
      user: { email: "person@example.test" },
      url: "https://auth.example.test/reset-password/ignored?callbackURL=%2F",
      token: "reset-token-123",
    });
    expect(sent).toHaveLength(2);
    expect(new URL(linkFrom(sent[1]!.html)).href)
      .toBe("https://auth.example.test/reset-password?token=reset-token-123");
    expect(sent[1]!.text).toContain("token=reset-token-123");
  });

  it("sanitizes Resend failures, timeouts, and network errors without leaking secrets", async () => {
    const httpMailer = createTransactionalMailer({
      baseURL: "https://auth.example.test",
      resendApiKey: TEST_KEY,
      emailFrom: FROM,
      fetchFn: async () => Response.json({ message: "provider detail must not surface" }, { status: 500 }),
    });
    const httpError = await httpMailer.sendVerificationEmail({
      user: { email: "person@example.test" },
      url: "https://auth.example.test/api/auth/verify-email?token=secret-token",
    }).catch((error: unknown) => error);
    expect(String(httpError)).toContain("Email delivery unavailable");
    expect(String(httpError)).not.toContain(TEST_KEY);
    expect(String(httpError)).not.toContain("secret-token");
    expect(String(httpError)).not.toContain("provider detail");

    const hangingFetch: MailFetch = (_input, init) => new Promise<Response>((_resolve, reject) => {
      init.signal?.addEventListener("abort", () => reject(new Error(`aborted with ${TEST_KEY}`)));
    });
    const timeoutMailer = createTransactionalMailer({
      baseURL: "https://auth.example.test",
      resendApiKey: TEST_KEY,
      emailFrom: FROM,
      fetchFn: hangingFetch,
      timeoutMs: 25,
    });
    const timeoutError = await timeoutMailer.sendResetPassword({
      user: { email: "person@example.test" },
      url: "",
      token: "secret-token",
    }).catch((error: unknown) => error);
    expect(String(timeoutError)).toContain("Email delivery unavailable");
    expect(String(timeoutError)).not.toContain(TEST_KEY);
    expect(String(timeoutError)).not.toContain("secret-token");

    const networkMailer = createTransactionalMailer({
      baseURL: "https://auth.example.test",
      resendApiKey: TEST_KEY,
      emailFrom: FROM,
      fetchFn: async () => { throw new Error(`network failure for ${TEST_KEY}`); },
    });
    const networkError = await networkMailer.sendVerificationEmail({
      user: { email: "person@example.test" },
      url: "https://auth.example.test/api/auth/verify-email?token=secret-token",
    }).catch((error: unknown) => error);
    expect(String(networkError)).not.toContain(TEST_KEY);
    expect(String(networkError)).not.toContain("secret-token");
  });

  it("routes QA verification recipients to the mailbox and fails closed for resets without Resend", async () => {
    const mailboxFetch = vi.fn(async () => new Response(null, { status: 204 }));
    const mailer = createTransactionalMailer({
      baseURL: STAGING_IDENTITY_ISSUER,
      qaMailbox: { fetch: mailboxFetch },
    });
    expect(mailer.isConfigured()).toBe(false);

    await mailer.sendVerificationEmail({
      user: { email: "qa-owner@tampiloka.invalid" },
      url: `${STAGING_IDENTITY_ISSUER}/api/auth/verify-email?token=t&callbackURL=%2F`,
    });
    expect(mailboxFetch).toHaveBeenCalledTimes(1);
    expect(mailboxFetch).toHaveBeenCalledWith("https://qa-mailbox.internal/messages", expect.objectContaining({
      method: "POST",
      redirect: "manual",
    }));

    // Real addresses have no Resend configuration, and the QA mailbox contract
    // only stores verification URLs, so resets fail closed instead of leaking
    // a reset URL into the mailbox.
    await expect(mailer.sendVerificationEmail({
      user: { email: "person@example.test" },
      url: `${STAGING_IDENTITY_ISSUER}/api/auth/verify-email?token=t`,
    })).rejects.toMatchObject({ status: "SERVICE_UNAVAILABLE" });
    await expect(mailer.sendResetPassword({
      user: { email: "qa-owner@tampiloka.invalid" },
      url: "",
      token: "reset-token",
    })).rejects.toMatchObject({ status: "SERVICE_UNAVAILABLE" });
    expect(mailboxFetch).toHaveBeenCalledTimes(1);
  });
});

it("verifies sign-up email and completes the forgot/reset password flow end to end", async () => {
  const issuer = "https://identity.test";
  const portal = getPortalConfig(issuer, "https://app.test/auth/callback", true);
  const productionPortal = getPortalConfig(issuer, portal.redirectUri);
  const secret = randomBytes(32).toString("base64url");
  const directory = mkdtempSync(join(tmpdir(), "tampiloka-mailer-"));
  const { db, client } = createIdentityDb({ url: `file:${join(directory, "identity.db")}` });
  const sent: SentEmail[] = [];
  const auth = createIdentityAuth({
    db,
    secret,
    baseURL: issuer,
    issuer,
    quiet: true,
    resendApiKey: TEST_KEY,
    emailFrom: FROM,
    mailerFetch: fakeResend(sent),
  });
  const app = createIdentityApp({
    db, auth, portal, interactiveAuth: { secret, googleEnabled: false },
  });
  const request = (path: string, init?: RequestInit) => app.request(new URL(path, issuer).href, init);
  const email = "owner@example.test";
  const initialPassword = randomBytes(24).toString("base64url");
  const newPassword = randomBytes(24).toString("base64url");
  const signIn = (password: string) => request("/api/auth/sign-in/email", {
    method: "POST",
    headers: { origin: issuer, "Content-Type": "application/json" },
    body: JSON.stringify({ email, password }),
  });
  const forgot = (address: string) => request("/forgot-password", {
    method: "POST",
    headers: { origin: issuer },
    body: new URLSearchParams({ email: address }),
  });
  const reset = (fields: Record<string, string>) => request("/reset-password", {
    method: "POST",
    headers: { origin: issuer },
    body: new URLSearchParams(fields),
  });

  try {
    await bootstrapIdentitySchema(client);
    await provisionPortal(db, productionPortal);
    await provisionPortal(db, portal);

    // Sign-up sends a verification email and the account verifies through it.
    const signUp = await request("/api/auth/sign-up/email", {
      method: "POST",
      headers: { origin: issuer, "Content-Type": "application/json" },
      body: JSON.stringify({ name: "Test Owner", email, password: initialPassword }),
    });
    expect(signUp.status).toBe(200);
    expect(sent).toHaveLength(1);
    expect(sent[0]!.to).toEqual([email]);
    const verificationLink = new URL(linkFrom(sent[0]!.html));
    expect(verificationLink.origin + verificationLink.pathname).toBe(issuer + "/api/auth/verify-email");
    expect(verificationLink.searchParams.get("token")).toBeTruthy();
    expect((await (await signIn(initialPassword)).json()).user.emailVerified).toBe(false);

    const verified = await request(verificationLink.href, { redirect: "manual" });
    expect([200, 302]).toContain(verified.status);
    expect((await (await signIn(initialPassword)).json()).user.emailVerified).toBe(true);

    // The signed sign-in page links to the same-origin forgot-password page,
    // carrying the signed OAuth query and no caller-supplied redirect.
    const verifier = randomBytes(32).toString("base64url");
    const parameters = new URLSearchParams({
      response_type: "code", client_id: DEPLOY_CLI_CLIENT_ID,
      redirect_uri: "http://127.0.0.1:45219/oauth/callback",
      scope: WORKSPACE_SCOPE, resource: issuer,
      state: randomBytes(16).toString("base64url"), prompt: "consent",
      code_challenge: createHash("sha256").update(verifier).digest("base64url"),
      code_challenge_method: "S256",
    });
    const begin = await request("/api/auth/oauth2/authorize?" + parameters);
    expect(begin.status).toBe(302);
    const signInPage = await request(begin.headers.get("location") ?? issuer);
    expect(signInPage.status).toBe(200);
    const signInBody = await signInPage.text();
    expect(signInBody).toContain("Lupa kata sandi?");
    expect(signInBody).toMatch(/href="\/forgot-password\?[^"]*ba_param=/);

    // Forgot-password answers generically for known and unknown emails; only
    // the known address produces a reset email.
    const forgotKnown = await forgot(email);
    expect(forgotKnown.status).toBe(200);
    expect(await forgotKnown.text()).toContain("Jika email tersebut terdaftar");
    const resets = () => sent.filter((message) => message.subject.includes("Atur ulang"));
    expect(resets()).toHaveLength(1);
    const forgotUnknown = await forgot("nobody@example.test");
    expect(forgotUnknown.status).toBe(200);
    expect(await forgotUnknown.text()).toContain("Jika email tersebut terdaftar");
    expect(resets()).toHaveLength(1);

    const resetLink = new URL(linkFrom(resets()[0]!.html));
    expect(resetLink.origin + resetLink.pathname).toBe(issuer + "/reset-password");
    const token = resetLink.searchParams.get("token") ?? "";
    expect(token).toBeTruthy();

    const resetForm = await request(`/reset-password?token=${encodeURIComponent(token)}`);
    expect(resetForm.status).toBe(200);
    expect(resetForm.headers.get("cache-control")).toBe("no-store");
    expect(resetForm.headers.get("content-security-policy")).toContain("default-src 'none'");
    expect(resetForm.headers.get("x-robots-tag")).toBe("noindex, nofollow");
    const resetFormBody = await resetForm.text();
    expect(resetFormBody).toContain(`name="token" value="${token}"`);
    expect(resetFormBody).toContain('name="newPassword"');

    // Validation failures keep the link usable; invalid and expired tokens
    // are rejected with the same generic message.
    const tooShort = await reset({ token, newPassword: "short", confirmPassword: "short" });
    expect(tooShort.status).toBe(400);
    expect(await tooShort.text()).toContain("minimal 8 karakter");

    const mismatch = await reset({ token, newPassword, confirmPassword: `${newPassword}x` });
    expect(mismatch.status).toBe(400);
    expect(await mismatch.text()).toContain("tidak cocok");

    const invalid = await reset({ token: "not-a-real-token", newPassword, confirmPassword: newPassword });
    expect(invalid.status).toBe(400);
    expect(await invalid.text()).toContain("tidak valid");

    const done = await reset({ token, newPassword, confirmPassword: newPassword });
    expect(done.status).toBe(200);
    expect(await done.text()).toContain("Kata sandi berhasil diubah");
    expect((await signIn(initialPassword)).status).toBe(401);
    expect((await signIn(newPassword)).status).toBe(200);

    // A fresh token expires after the default hour.
    await forgot(email);
    expect(resets()).toHaveLength(2);
    const expiredToken = new URL(linkFrom(resets()[1]!.html)).searchParams.get("token") ?? "";
    vi.setSystemTime(new Date(Date.now() + 3601_000));
    try {
      const expired = await reset({ token: expiredToken, newPassword, confirmPassword: newPassword });
      expect(expired.status).toBe(400);
      expect(await expired.text()).toContain("tidak valid");
    } finally {
      vi.useRealTimers();
    }

    // Tokens rendered into the form are HTML-escaped.
    const forged = await request(`/reset-password?token=${encodeURIComponent('"><script>alert(1)</script>')}`);
    expect(forged.status).toBe(200);
    const forgedBody = await forged.text();
    expect(forgedBody).not.toContain('"><script>alert(1)</script>');
    expect(forgedBody).toContain("&lt;script&gt;");
  } finally {
    client.close();
    rmSync(directory, { recursive: true, force: true });
  }
}, 20_000);

it("keeps verification and reset disabled (fail closed) when no mailer is configured", async () => {
  const issuer = "https://identity.test";
  const portal = getPortalConfig(issuer, "https://app.test/auth/callback", true);
  const secret = randomBytes(32).toString("base64url");
  const directory = mkdtempSync(join(tmpdir(), "tampiloka-mailer-disabled-"));
  const { db, client } = createIdentityDb({ url: `file:${join(directory, "identity.db")}` });
  const auth = createIdentityAuth({ db, secret, baseURL: issuer, issuer, quiet: true });
  const app = createIdentityApp({
    db, auth, portal, interactiveAuth: { secret, googleEnabled: false },
  });
  const request = (path: string, init?: RequestInit) => app.request(new URL(path, issuer).href, init);

  try {
    await bootstrapIdentitySchema(client);
    const signUp = await request("/api/auth/sign-up/email", {
      method: "POST",
      headers: { origin: issuer, "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "Test Owner",
        email: "owner@example.test",
        password: randomBytes(24).toString("base64url"),
      }),
    });
    expect(signUp.status).toBe(200);
    expect((await signUp.json()).user.emailVerified).toBe(false);

    const resetRequest = await request("/api/auth/request-password-reset", {
      method: "POST",
      headers: { origin: issuer, "Content-Type": "application/json" },
      body: JSON.stringify({ email: "owner@example.test" }),
    });
    expect(resetRequest.status).toBe(400);
    expect((await resetRequest.json()).code).toBe("RESET_PASSWORD_DISABLED");

    // The UI stays generic even while delivery is disabled.
    const forgotPage = await request("/forgot-password", {
      method: "POST",
      headers: { origin: issuer },
      body: new URLSearchParams({ email: "owner@example.test" }),
    });
    expect(forgotPage.status).toBe(200);
    expect(await forgotPage.text()).toContain("Jika email tersebut terdaftar");
  } finally {
    client.close();
    rmSync(directory, { recursive: true, force: true });
  }
}, 20_000);
