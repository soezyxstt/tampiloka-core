import { verifyOAuthQueryParams } from "@better-auth/oauth-provider";
import { eq } from "drizzle-orm";
import { Hono, type Context } from "hono";
import { bodyLimit } from "hono/body-limit";
import { html } from "hono/html";
import { CLOUDFLARE_CLIENT_IP_HEADER, type IdentityAuth } from "./auth.js";
import type { IdentityDb } from "./db/index.js";
import { oauthClient } from "./db/schema.js";
import type { PortalConfig } from "./portal.js";

const responseHeaders = {
  "Cache-Control": "no-store",
  "Referrer-Policy": "no-referrer",
  "X-Robots-Tag": "noindex, nofollow",
  "X-Content-Type-Options": "nosniff",
  "Content-Security-Policy": "default-src 'none'; base-uri 'none'; frame-ancestors 'none'",
};

export interface InteractiveAuthOptions {
  secret: string;
  googleEnabled: boolean;
  consentPage?: string;
  clientIp?: string | null;
  trustCloudflareClientIp?: boolean;
  /**
   * Sign-in destination used by the password-reset pages when the
   * staging-only interactive sign-in pages are not mounted (production).
   * Falls back to the Portal `/auth/start` URL derived from the portal
   * redirect URI when not configured.
   */
  loginPage?: string;
  /**
   * Mount the staging-only `/sign-in` and `/consent` pages. Defaults to
   * `portal.deployCli` for callers that pass interactive auth explicitly.
   * `/forgot-password` and `/reset-password` are mounted regardless, so
   * transactional reset links work in production as well as staging.
   */
  includeSignInAndConsent?: boolean;
}

export interface PasswordResetPagesOptions {
  clientIp?: string | null;
  trustCloudflareClientIp?: boolean;
  loginPage?: string;
}

interface IdentityPagesOptions {
  secret?: string;
  googleEnabled?: boolean;
  consentPage?: string;
  clientIp?: string | null;
  trustCloudflareClientIp?: boolean;
  loginPage?: string;
  includeSignInAndConsent?: boolean;
}

function createIdentityPages(
  auth: IdentityAuth,
  portal: PortalConfig,
  db: IdentityDb | null,
  { secret = "", googleEnabled = false, consentPage = "/consent", clientIp, trustCloudflareClientIp = false, loginPage, includeSignInAndConsent }: IdentityPagesOptions,
) {
  const includeSignInAndConsentPages = includeSignInAndConsent ?? portal.deployCli;
  const app = new Hono();
  const portalStart = new URL("/auth/start", portal.redirectUri).href;
  const consentDestination = new URL(consentPage, portal.issuer).href;
  const resolveClientIp = (c: Context): string | null =>
    clientIp ?? (trustCloudflareClientIp ? c.req.header(CLOUDFLARE_CLIENT_IP_HEADER) ?? null : null);

  // Staging (deployCli): return to the same-origin interactive sign-in page,
  // preserving the signed OAuth query so the CLI flow can continue.
  // Production: `/sign-in` is intentionally not mounted on the Identity host,
  // so link to the configured portal login page instead — or to the Portal
  // `/auth/start` URL when no login page is configured — never to a 404.
  function backToSignIn(queryString = "") {
    return includeSignInAndConsentPages ? `/sign-in${queryString}` : (loginPage ?? portalStart);
  }

  function page(title: string, body: ReturnType<typeof html>, status = 200) {
    return new Response(String(html`<!doctype html>
      <html lang="id"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
      <title>${title} | Tampiloka</title></head><body><main><h1>${title}</h1>${body}</main></body></html>`), {
      status,
      headers: {
        ...responseHeaders,
        "Content-Type": "text/html; charset=utf-8",
        // Preserve Origin on form POSTs and keep signed paths and queries out of Referer.
        "Referrer-Policy": "strict-origin",
      },
    });
  }

  function signIn(status = 200, queryString = "") {
    return page("Masuk ke Tampiloka", html`
      ${status !== 200 ? html`<p role="alert">Gagal masuk. Coba lagi.</p>` : ""}
      <form method="post">
        <p><label>Email <input name="email" type="email" autocomplete="username" required></label></p>
        <p><label>Kata sandi <input name="password" type="password" autocomplete="current-password" required></label></p>
        <button>Masuk</button>
      </form>
      <p><a href="/forgot-password${queryString}">Lupa kata sandi?</a></p>
      ${googleEnabled ? html`<form method="post"><button name="action" value="google">Lanjutkan dengan Google</button></form>` : ""}`, status);
  }

  function forgotPassword(queryString = "", status = 200) {
    return page("Lupa kata sandi", html`
      <p>Masukkan email akun Anda. Jika email terdaftar, kami akan mengirim tautan untuk mengatur ulang kata sandi.</p>
      <form method="post">
        <p><label>Email <input name="email" type="email" autocomplete="email" required></label></p>
        <button>Kirim tautan atur ulang</button>
      </form>
      <p><a href="${backToSignIn(queryString)}">Kembali masuk</a></p>`, status);
  }

  function forgotPasswordSent(queryString = "") {
    return page("Periksa email Anda", html`
      <p>Jika email tersebut terdaftar, tautan atur ulang kata sandi telah kami kirim. Periksa kotak masuk Anda.</p>
      <p><a href="${backToSignIn(queryString)}">Kembali masuk</a></p>`);
  }

  function resetPassword(token: string, message?: string, status = 200) {
    return page("Atur ulang kata sandi", html`
      ${message ? html`<p role="alert">${message}</p>` : ""}
      <form method="post">
        <input type="hidden" name="token" value="${token}">
        <p><label>Kata sandi baru <input name="newPassword" type="password" autocomplete="new-password" minlength="8" maxlength="128" required></label></p>
        <p><label>Ulangi kata sandi baru <input name="confirmPassword" type="password" autocomplete="new-password" minlength="8" maxlength="128" required></label></p>
        <button>Simpan kata sandi baru</button>
      </form>
      <p><a href="/forgot-password">Minta tautan baru</a></p>
      <p><a href="${portalStart}">Ke Portal</a></p>`, status);
  }

  function resetPasswordDone() {
    return page("Kata sandi berhasil diubah", html`
      <p>Kata sandi Anda telah diperbarui. Silakan masuk dengan kata sandi baru.</p>
      <p><a href="${portalStart}">Masuk ke Portal</a></p>`);
  }

  // Re-encode the current query so it can be carried into same-origin links
  // without ever trusting a caller-supplied redirect target.
  function safeQuery(url: URL) {
    const encoded = new URLSearchParams(url.search).toString();
    return encoded ? `?${encoded}` : "";
  }

  function rejected(status: number) {
    return page("Permintaan otorisasi tidak dapat dilanjutkan",
      html`<p>Mulai kembali dari aplikasi yang meminta Anda masuk.</p>`, status);
  }

  function redirect(location: string, response?: Response) {
    const headers = new Headers({ ...responseHeaders, Location: location });
    for (const cookie of response?.headers.getSetCookie() ?? []) headers.append("Set-Cookie", cookie);
    return new Response(null, { status: 303, headers });
  }

  async function currentQuery(url: URL) {
    const fields = new Set(url.searchParams.getAll("ba_param"));
    if (!fields.size) return null;
    const query = new URLSearchParams([...url.searchParams].filter(([key]) =>
      key === "ba_param" || key === "sig" || fields.has(key)));
    return await verifyOAuthQueryParams(query.toString(), secret) ? query : null;
  }

  function continuation(raw: string, query: URLSearchParams, google: boolean) {
    const next = new URL(raw, portal.issuer);
    if (next.username || next.password || next.hash) return null;
    if (google) return next.origin === "https://accounts.google.com" ? next.href : null;
    const nextPage = new URL(next);
    nextPage.search = "";
    if (nextPage.href === consentDestination) return next.searchParams.has("sig") ? next.href : null;
    const callback = new URL(query.get("redirect_uri") ?? "");
    const state = query.get("state");
    if (state !== next.searchParams.get("state") || !(next.searchParams.has("code") || next.searchParams.has("error"))) {
      return null;
    }
    // Registered OAuth callbacks can include query parameters. Preserve those
    // when verifying the returned URL and ignore only OAuth response parameters.
    for (const name of ["code", "error", "error_description", "error_uri", "iss", "state"]) next.searchParams.delete(name);
    return next.href === callback.href ? new URL(raw, portal.issuer).href : null;
  }

  // Staging-only interactive pages: mounted only for the deploy-CLI portal
  // (see includeSignInAndConsentPages above). Production Identity hosts
  // intentionally do not serve these; the password-reset pages below are
  // mounted in both configurations.
  async function signInOrConsent(c: Context) {
    if (!db) return rejected(404);
    const url = new URL(c.req.url);
    const login = url.pathname === "/sign-in";
    const post = c.req.method === "POST";
    if (!post && login && !url.searchParams.has("sig")) return redirect(portalStart);
    if (post && c.req.header("origin") !== portal.issuer) return rejected(403);

    try {
      const query = await currentQuery(url);
      if (!query) return rejected(400);
      if (!post) {
        if (login) return signIn(200, safeQuery(url));
        if (!(await auth.api.getSession({ headers: c.req.raw.headers }))) return rejected(401);
        const [client] = await db.select({ name: oauthClient.name, disabled: oauthClient.disabled })
          .from(oauthClient).where(eq(oauthClient.clientId, query.get("client_id") ?? ""));
        if (!client || client.disabled) return rejected(400);
        return page("Izinkan akses", html`
          <p>${client.name ?? "Aplikasi Tampiloka"} meminta akses berikut.</p>
          <ul>${(query.get("scope") ?? "").split(/\s+/).filter(Boolean).map(scope => html`<li>${scope}</li>`)}</ul>
          <form method="post">
            <button name="action" value="deny">Tolak</button>
            <button name="action" value="allow">Izinkan</button>
          </form>`);
      }

      // Form parameters never override the verified OAuth request.
      const fields = await c.req.parseBody();
      const google = login && fields.action === "google";
      if (google && !googleEnabled) return rejected(400);
      if (!login && fields.action !== "allow" && fields.action !== "deny") return rejected(400);
      const endpoint = login ? (google ? "/sign-in/social" : "/sign-in/email") : "/oauth2/consent";
      const input = login
        ? google
          ? { provider: "google", callbackURL: url.href, errorCallbackURL: url.href, disableRedirect: true }
          : { email: fields.email, password: fields.password }
        : { accept: fields.action === "allow" };
      const headers = new Headers({
        origin: portal.issuer, "Content-Type": "application/json", Accept: "application/json",
      });
      const cookie = c.req.header("cookie");
      if (cookie) headers.set("Cookie", cookie);
      const resolvedClientIp = resolveClientIp(c);
      if (resolvedClientIp) headers.set(CLOUDFLARE_CLIENT_IP_HEADER, resolvedClientIp);
      const result = await auth.handler(new Request(portal.issuer + "/api/auth" + endpoint, {
        method: "POST", headers, body: JSON.stringify({ ...input, oauth_query: query.toString() }),
      }));
      if (result.status === 429) {
        const response = login ? signIn(429, safeQuery(url)) : rejected(429);
        const retryAfter = result.headers.get("Retry-After") ?? result.headers.get("X-Retry-After");
        if (retryAfter) response.headers.set("Retry-After", retryAfter);
        return response;
      }
      if (!result.ok) return login ? signIn(401, safeQuery(url)) : rejected(400);
      const { url: next } = await result.json() as { url?: unknown };
      const location = typeof next === "string" ? continuation(next, query, google) : null;
      return location ? redirect(location, result) : rejected(400);
    } catch {
      return rejected(400);
    }
  }

  if (includeSignInAndConsentPages && db && secret) {
    app.post("/sign-in", bodyLimit({ maxSize: 8192 }));
    app.post("/consent", bodyLimit({ maxSize: 8192 }));
    app.on(["GET", "POST"], ["/sign-in", "/consent"], signInOrConsent);
  }

  app.post("/forgot-password", bodyLimit({ maxSize: 8192 }));
  app.on(["GET", "POST"], "/forgot-password", async (c) => {
    const url = new URL(c.req.url);
    const queryString = safeQuery(url);
    if (c.req.method === "GET") return forgotPassword(queryString);
    if (c.req.header("origin") !== portal.issuer) return rejected(403);

    try {
      const fields = await c.req.parseBody();
      const email = typeof fields.email === "string" ? fields.email.trim() : "";
      if (email) {
        const headers = new Headers({
          origin: portal.issuer, "Content-Type": "application/json", Accept: "application/json",
        });
        const resolvedClientIp = resolveClientIp(c);
        if (resolvedClientIp) headers.set(CLOUDFLARE_CLIENT_IP_HEADER, resolvedClientIp);
        await auth.handler(new Request(portal.issuer + "/api/auth/request-password-reset", {
          method: "POST",
          headers,
          body: JSON.stringify({ email, redirectTo: portal.issuer + "/reset-password" }),
        }));
      }
    } catch {
      // Always generic: never reveal whether the email exists or delivery is configured.
    }
    return forgotPasswordSent(queryString);
  });

  app.post("/reset-password", bodyLimit({ maxSize: 8192 }));
  app.on(["GET", "POST"], "/reset-password", async (c) => {
    const url = new URL(c.req.url);
    const invalidLink = "Tautan kedaluwarsa atau tidak valid. Minta tautan baru melalui Lupa kata sandi.";
    if (c.req.method === "GET") {
      const token = url.searchParams.get("token") ?? "";
      if (!token) return resetPassword("", invalidLink, 400);
      return resetPassword(token);
    }
    if (c.req.header("origin") !== portal.issuer) return rejected(403);

    let token = "";
    try {
      const fields = await c.req.parseBody();
      token = typeof fields.token === "string" ? fields.token : "";
      const newPassword = typeof fields.newPassword === "string" ? fields.newPassword : "";
      const confirmPassword = typeof fields.confirmPassword === "string" ? fields.confirmPassword : "";
      if (!token) return resetPassword("", invalidLink, 400);
      if (newPassword.length < 8) return resetPassword(token, "Kata sandi minimal 8 karakter.", 400);
      if (newPassword.length > 128) return resetPassword(token, "Kata sandi terlalu panjang.", 400);
      if (confirmPassword !== newPassword) return resetPassword(token, "Konfirmasi kata sandi tidak cocok.", 400);

      const headers = new Headers({
        origin: portal.issuer, "Content-Type": "application/json", Accept: "application/json",
      });
      const cookie = c.req.header("cookie");
      if (cookie) headers.set("Cookie", cookie);
      const resolvedClientIp = resolveClientIp(c);
      if (resolvedClientIp) headers.set(CLOUDFLARE_CLIENT_IP_HEADER, resolvedClientIp);
      const result = await auth.handler(new Request(portal.issuer + "/api/auth/reset-password", {
        method: "POST",
        headers,
        body: JSON.stringify({ token, newPassword }),
      }));
      if (result.status === 429) {
        const response = resetPassword(token, "Terlalu banyak percobaan. Coba lagi nanti.", 429);
        const retryAfter = result.headers.get("Retry-After") ?? result.headers.get("X-Retry-After");
        if (retryAfter) response.headers.set("Retry-After", retryAfter);
        return response;
      }
      if (!result.ok) return resetPassword(token, invalidLink, 400);
      return resetPasswordDone();
    } catch {
      return resetPassword(token, invalidLink, 400);
    }
  });
  return app;
}

export function createInteractiveAuthPages(
  auth: IdentityAuth,
  portal: PortalConfig,
  db: IdentityDb,
  options: InteractiveAuthOptions,
) {
  return createIdentityPages(auth, portal, db, options);
}

/**
 * Mounts only `/forgot-password` and `/reset-password` (no staging-only
 * `/sign-in` or `/consent`). Used when a portal is configured without
 * interactive auth options, e.g. production Identity hosts where reset
 * links from transactional email must still resolve.
 */
export function createPasswordResetPages(
  auth: IdentityAuth,
  portal: PortalConfig,
  options: PasswordResetPagesOptions = {},
) {
  return createIdentityPages(auth, portal, null, {
    ...options, includeSignInAndConsent: false,
  });
}
