import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { createIdentityApp } from "./app.js";
import { createIdentityAuth } from "./auth.js";
import { bootstrapIdentitySchema } from "./db/bootstrap.js";
import { createIdentityDb } from "./db/index.js";
import { provisionPortal } from "./db/provision.js";
import { getPortalConfig, STAGING_IDENTITY_ISSUER } from "./portal.js";
import worker, { type WorkerEnv } from "./worker.js";

const PROD_ISSUER = "https://auth.tampiloka.site";
const PORTAL_REDIRECT_URI = "https://app.tampiloka.site/auth/callback";
const PORTAL_START = "https://app.tampiloka.site/auth/start";
// Mirrors the production `LOGIN_PAGE_URL` var in wrangler.jsonc.
const LOGIN_PAGE_URL = "https://tampiloka.site/auth/sign-in";
const TEST_KEY = "re_test_key_must_never_leak";
const FROM = "Tampiloka <no-reply@example.test>";

interface SentEmail {
  to: string[];
  subject: string;
  html: string;
  text: string;
}

function linkFrom(html: string): string {
  const match = /href="([^"]+)"/.exec(html);
  if (!match?.[1]) throw new Error("email link missing");
  return match[1].replaceAll("&amp;", "&");
}

/**
 * Captures Resend calls made through the Worker's global fetch. The worker
 * wiring under test is the real production path (`getPortalConfig` derives
 * `deployCli` from the issuer), so only the external Resend HTTP call is
 * stubbed; every other request goes through worker.fetch in-process.
 */
function stubResend(sent: SentEmail[]) {
  vi.stubGlobal("fetch", async (input: string | URL | Request, init?: RequestInit) => {
    if (String(input) !== "https://api.resend.com/emails") {
      throw new Error(`unexpected external fetch: ${String(input)}`);
    }
    const body = JSON.parse(String(init?.body)) as SentEmail;
    sent.push({ to: body.to, subject: body.subject, html: body.html, text: body.text });
    return Response.json({ id: "test-message-id" });
  });
}

function productionEnv(directory: string): WorkerEnv {
  return {
    DATABASE_URL: `file:${join(directory, "identity.db")}`,
    DATABASE_AUTH_TOKEN: "local-test",
    BETTER_AUTH_SECRET: randomBytes(32).toString("base64url"),
    BETTER_AUTH_URL: PROD_ISSUER,
    PORTAL_REDIRECT_URI,
    LOGIN_PAGE_URL,
    // The Identity origin itself plus the production portal origins.
    TRUSTED_ORIGINS: `${PROD_ISSUER},https://tampiloka.site,https://app.tampiloka.site`,
    RESEND_API_KEY: TEST_KEY,
    EMAIL_FROM: FROM,
  };
}

describe("production password-reset wiring (deployCli: false)", () => {
  it("serves forgot/reset pages on the production issuer and completes a reset end to end", async () => {
    const portal = getPortalConfig(PROD_ISSUER, PORTAL_REDIRECT_URI);
    expect(portal.deployCli).toBe(false);

    const directory = mkdtempSync(join(tmpdir(), "tampiloka-prod-reset-"));
    const env = productionEnv(directory);
    const { db, client } = createIdentityDb({ url: env.DATABASE_URL });
    const sent: SentEmail[] = [];
    const request = (path: string, init?: RequestInit) =>
      worker.fetch(new Request(new URL(path, PROD_ISSUER).href, init), env);

    try {
      await bootstrapIdentitySchema(client);
      await provisionPortal(db, portal);
      stubResend(sent);

      // GET /forgot-password: mounted in production, with hardened headers.
      const forgotPage = await request("/forgot-password");
      expect(forgotPage.status).toBe(200);
      expect(forgotPage.headers.get("cache-control")).toBe("no-store");
      expect(forgotPage.headers.get("content-security-policy")).toContain("default-src 'none'");
      expect(forgotPage.headers.get("x-robots-tag")).toBe("noindex, nofollow");
      const forgotBody = await forgotPage.text();
      expect(forgotBody).toContain('name="email"');
      // Back-to-sign-in goes to the configured portal login page, never to
      // the (unmounted) same-origin /sign-in on the Identity host.
      expect(forgotBody).toContain(`href="${LOGIN_PAGE_URL}"`);
      expect(forgotBody).not.toContain('href="/sign-in');

      // POST /forgot-password is Origin-checked.
      const wrongOrigin = await request("/forgot-password", {
        method: "POST",
        headers: { origin: "https://evil.test" },
        body: new URLSearchParams({ email: "owner@example.test" }),
      });
      expect(wrongOrigin.status).toBe(403);
      await wrongOrigin.text();

      // GET /reset-password?token=... renders the reset form in production.
      const resetForm = await request("/reset-password?token=test-tok");
      expect(resetForm.status).toBe(200);
      expect(resetForm.headers.get("cache-control")).toBe("no-store");
      expect(resetForm.headers.get("content-security-policy")).toContain("default-src 'none'");
      const resetFormBody = await resetForm.text();
      expect(resetFormBody).toContain('name="token" value="test-tok"');
      expect(resetFormBody).toContain('name="newPassword"');
      expect(resetFormBody).toContain('name="confirmPassword"');

      // A bare link without a token stays a 400 (no mounted-route confusion:
      // the route exists, the link is simply invalid).
      expect((await request("/reset-password")).status).toBe(400);

      // POST /forgot-password answers generically for unknown emails and
      // sends no mail (non-enumerating).
      const forgotUnknown = await request("/forgot-password", {
        method: "POST",
        headers: { origin: PROD_ISSUER },
        body: new URLSearchParams({ email: "nobody@example.test" }),
      });
      expect(forgotUnknown.status).toBe(200);
      const forgotUnknownBody = await forgotUnknown.text();
      expect(forgotUnknownBody).toContain("Jika email tersebut terdaftar");
      expect(forgotUnknownBody).toContain(`href="${LOGIN_PAGE_URL}"`);
      expect(sent).toHaveLength(0);

      // Sign up through the production worker wiring, then verify via the
      // transactional verification email captured by the Resend stub.
      const email = "owner@example.test";
      const initialPassword = randomBytes(24).toString("base64url");
      const newPassword = randomBytes(24).toString("base64url");
      const signUp = await request("/api/auth/sign-up/email", {
        method: "POST",
        headers: { origin: PROD_ISSUER, "Content-Type": "application/json" },
        body: JSON.stringify({ name: "Prod Owner", email, password: initialPassword }),
      });
      expect(signUp.status).toBe(200);
      await signUp.text();
      expect(sent).toHaveLength(1);
      const verified = await request(linkFrom(sent[0]!.html), { redirect: "manual" });
      expect([200, 302]).toContain(verified.status);
      await verified.text();

      // Forgot-password for a known address sends exactly one reset email
      // whose link lands back on this production host's /reset-password.
      const forgotKnown = await request("/forgot-password", {
        method: "POST",
        headers: { origin: PROD_ISSUER },
        body: new URLSearchParams({ email }),
      });
      expect(forgotKnown.status).toBe(200);
      expect(await forgotKnown.text()).toContain("Jika email tersebut terdaftar");
      const resets = sent.filter((message) => message.subject.includes("Atur ulang"));
      expect(resets).toHaveLength(1);
      const resetLink = new URL(linkFrom(resets[0]!.html));
      expect(resetLink.origin + resetLink.pathname).toBe(PROD_ISSUER + "/reset-password");
      const token = resetLink.searchParams.get("token") ?? "";
      expect(token).toBeTruthy();

      const reset = (fields: Record<string, string>, origin = PROD_ISSUER) => request("/reset-password", {
        method: "POST",
        headers: { origin },
        body: new URLSearchParams(fields),
      });

      // Token validation/reset goes through the real production wiring:
      // wrong origin is rejected without consuming the token, a mismatched
      // confirmation keeps the link usable, and a valid submit resets.
      expect((await reset({ token, newPassword, confirmPassword: newPassword }, "https://evil.test")).status)
        .toBe(403);
      const mismatch = await reset({ token, newPassword, confirmPassword: `${newPassword}x` });
      expect(mismatch.status).toBe(400);
      expect(await mismatch.text()).toContain("tidak cocok");

      const invalid = await reset({ token: "not-a-real-token", newPassword, confirmPassword: newPassword });
      expect(invalid.status).toBe(400);
      expect(await invalid.text()).toContain("tidak valid");

      const done = await reset({ token, newPassword, confirmPassword: newPassword });
      expect(done.status).toBe(200);
      const doneBody = await done.text();
      expect(doneBody).toContain("Kata sandi berhasil diubah");
      expect(doneBody).toContain(`href="${PORTAL_START}"`);

      const signIn = (password: string) => request("/api/auth/sign-in/email", {
        method: "POST",
        headers: { origin: PROD_ISSUER, "Content-Type": "application/json" },
        body: JSON.stringify({ email, password }),
      });
      expect((await signIn(initialPassword)).status).toBe(401);
      expect((await signIn(newPassword)).status).toBe(200);

      // Staging-only pages stay unmounted on the production host.
      expect((await request("/sign-in")).status).toBe(404);
      expect((await request("/consent")).status).toBe(404);
    } finally {
      vi.unstubAllGlobals();
      client.close();
      rmSync(directory, { recursive: true, force: true });
    }
  }, 20_000);

  it("keeps the staging back-link on same-origin /sign-in and falls back to Portal /auth/start in production", async () => {
    const directory = mkdtempSync(join(tmpdir(), "tampiloka-reset-backlink-"));
    const { client } = createIdentityDb({ url: `file:${join(directory, "staging.db")}` });
    const stagingEnv: WorkerEnv = {
      DATABASE_URL: `file:${join(directory, "staging.db")}`,
      DATABASE_AUTH_TOKEN: "local-test",
      BETTER_AUTH_SECRET: randomBytes(32).toString("base64url"),
      BETTER_AUTH_URL: STAGING_IDENTITY_ISSUER,
      PORTAL_REDIRECT_URI,
    };
    const prodEnv: WorkerEnv = {
      ...stagingEnv,
      BETTER_AUTH_SECRET: randomBytes(32).toString("base64url"),
      BETTER_AUTH_URL: PROD_ISSUER,
    };

    try {
      // Staging (deployCli derived true from the staging issuer): the
      // forgot page preserves the signed OAuth query back to /sign-in.
      const stagingForgot = await worker.fetch(
        new Request(`${STAGING_IDENTITY_ISSUER}/forgot-password?ba_param=abc&sig=xyz`),
        stagingEnv,
      );
      expect(stagingForgot.status).toBe(200);
      expect(await stagingForgot.text()).toContain('href="/sign-in?ba_param=abc');

      // Production without LOGIN_PAGE_URL: fall back to Portal /auth/start.
      const prodForgot = await worker.fetch(
        new Request(`${PROD_ISSUER}/forgot-password`),
        prodEnv,
      );
      expect(prodForgot.status).toBe(200);
      const prodBody = await prodForgot.text();
      expect(prodBody).toContain(`href="${PORTAL_START}"`);
      expect(prodBody).not.toContain('href="/sign-in');

      // Direct app wiring: a production portal with no interactiveAuth at
      // all still mounts the password-reset pages (and only those).
      const portal = getPortalConfig(PROD_ISSUER, PORTAL_REDIRECT_URI);
      const { db, client: appClient } = createIdentityDb({ url: `file:${join(directory, "app.db")}` });
      try {
        const auth = createIdentityAuth({
          db,
          secret: randomBytes(32).toString("base64url"),
          baseURL: PROD_ISSUER,
          issuer: PROD_ISSUER,
        });
        const app = createIdentityApp({ db, auth, portal });
        const appRequest = (path: string, init?: RequestInit) =>
          app.request(new URL(path, PROD_ISSUER).href, init);

        const forgot = await appRequest("/forgot-password");
        expect(forgot.status).toBe(200);
        expect(await forgot.text()).toContain(`href="${PORTAL_START}"`);

        const resetForm = await appRequest("/reset-password?token=test-tok");
        expect(resetForm.status).toBe(200);
        expect(await resetForm.text()).toContain('name="token" value="test-tok"');

        expect((await appRequest("/sign-in")).status).toBe(404);
        expect((await appRequest("/consent")).status).toBe(404);
      } finally {
        appClient.close();
      }
    } finally {
      client.close();
      rmSync(directory, { recursive: true, force: true });
    }
  }, 20_000);
});
