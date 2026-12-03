import { verifyOAuthQueryParams } from "@better-auth/oauth-provider";
import { eq } from "drizzle-orm";
import { Hono } from "hono";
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
}

export function createInteractiveAuthPages(
  auth: IdentityAuth,
  portal: PortalConfig,
  db: IdentityDb,
  { secret, googleEnabled, consentPage = "/consent", clientIp }: InteractiveAuthOptions,
) {
  const app = new Hono();
  const portalStart = new URL("/auth/start", portal.redirectUri).href;
  const consentDestination = new URL(consentPage, portal.issuer).href;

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

  function signIn(status = 200) {
    return page("Masuk ke Tampiloka", html`
      ${status !== 200 ? html`<p role="alert">Gagal masuk. Coba lagi.</p>` : ""}
      <form method="post">
        <p><label>Email <input name="email" type="email" autocomplete="username" required></label></p>
        <p><label>Kata sandi <input name="password" type="password" autocomplete="current-password" required></label></p>
        <button>Masuk</button>
      </form>
      ${googleEnabled ? html`<form method="post"><button name="action" value="google">Lanjutkan dengan Google</button></form>` : ""}`, status);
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

  app.post("/sign-in", bodyLimit({ maxSize: 8192 }));
  app.post("/consent", bodyLimit({ maxSize: 8192 }));
  app.on(["GET", "POST"], ["/sign-in", "/consent"], async (c) => {
    const url = new URL(c.req.url);
    const login = url.pathname === "/sign-in";
    const post = c.req.method === "POST";
    if (!post && login && !url.searchParams.has("sig")) return redirect(portalStart);
    if (post && c.req.header("origin") !== portal.issuer) return rejected(403);

    try {
      const query = await currentQuery(url);
      if (!query) return rejected(400);
      if (!post) {
        if (login) return signIn();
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
      if (clientIp) headers.set(CLOUDFLARE_CLIENT_IP_HEADER, clientIp);
      const result = await auth.handler(new Request(portal.issuer + "/api/auth" + endpoint, {
        method: "POST", headers, body: JSON.stringify({ ...input, oauth_query: query.toString() }),
      }));
      if (result.status === 429) {
        const response = login ? signIn(429) : rejected(429);
        const retryAfter = result.headers.get("Retry-After") ?? result.headers.get("X-Retry-After");
        if (retryAfter) response.headers.set("Retry-After", retryAfter);
        return response;
      }
      if (!result.ok) return login ? signIn(401) : rejected(400);
      const { url: next } = await result.json() as { url?: unknown };
      const location = typeof next === "string" ? continuation(next, query, google) : null;
      return location ? redirect(location, result) : rejected(400);
    } catch {
      return rejected(400);
    }
  });
  return app;
}
