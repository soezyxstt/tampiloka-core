function base64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  for (const b of bytes) {
    binary += String.fromCharCode(b);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function generateCodeVerifier(byteLength = 32): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return base64UrlEncode(bytes);
}

export async function generateCodeChallenge(verifier: string): Promise<string> {
  const data = new TextEncoder().encode(verifier);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return base64UrlEncode(new Uint8Array(digest));
}

export function generateOAuthState(): string {
  return generateCodeVerifier(24);
}

export interface BuildAuthorizeUrlOptions {
  identityBaseUrl: string;
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  state: string;
  scopes?: string[];
  resource?: string;
  returnTo?: string;
}

export function buildAuthorizeUrl(options: BuildAuthorizeUrlOptions): string {
  const url = new URL("/api/auth/oauth2/authorize", options.identityBaseUrl);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("client_id", options.clientId);
  url.searchParams.set("redirect_uri", options.redirectUri);
  url.searchParams.set(
    "scope",
    (
      options.scopes ?? [
        "openid",
        "profile",
        "email",
        "offline_access",
        "tampiloka:workspaces",
      ]
    ).join(" "),
  );
  url.searchParams.set("code_challenge", options.codeChallenge);
  url.searchParams.set("code_challenge_method", "S256");
  url.searchParams.set("state", options.state);
  if (options.resource) {
    url.searchParams.set("resource", options.resource);
  }
  if (options.returnTo) {
    url.searchParams.set("return_to", options.returnTo);
  }
  return url.toString();
}

export interface ExchangeCodeOptions {
  identityBaseUrl: string;
  clientId: string;
  clientSecret?: string;
  code: string;
  redirectUri: string;
  codeVerifier: string;
  resource?: string;
  fetchImpl?: typeof fetch;
}

export interface OAuthTokenResponse {
  access_token: string;
  token_type: string;
  expires_in?: number;
  refresh_token?: string;
  id_token?: string;
  scope?: string;
}

export async function exchangeAuthorizationCode(
  options: ExchangeCodeOptions,
): Promise<OAuthTokenResponse> {
  const fetchFn = options.fetchImpl ?? fetch;
  const tokenUrl = new URL("/api/auth/oauth2/token", options.identityBaseUrl);
  const body = new URLSearchParams({
    grant_type: "authorization_code",
    client_id: options.clientId,
    code: options.code,
    redirect_uri: options.redirectUri,
    code_verifier: options.codeVerifier,
  });
  if (options.clientSecret) {
    body.set("client_secret", options.clientSecret);
  }
  if (options.resource) {
    body.set("resource", options.resource);
  }

  const res = await fetchFn(tokenUrl.toString(), {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: body.toString(),
  });

  if (!res.ok) {
    const errText = await res.text().catch(() => "");
    throw new Error(
      `OAuth token exchange failed (${res.status}): ${errText || res.statusText}`,
    );
  }

  return (await res.json()) as OAuthTokenResponse;
}
