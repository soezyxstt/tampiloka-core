import {
  OAuthTokenResponseSchema,
  type OAuthTokenResponse,
} from "@tampiloka/contracts";
import { composeFetchSignal } from "./fetch-signal.js";

export type { OAuthTokenResponse };

const BASE64URL_ALPHABET =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const MAX_ERROR_BODY_LENGTH = 512;

function base64UrlEncode(bytes: Uint8Array): string {
  let out = "";
  let i = 0;
  for (; i + 2 < bytes.length; i += 3) {
    const triplet = (bytes[i]! << 16) | (bytes[i + 1]! << 8) | bytes[i + 2]!;
    out +=
      BASE64URL_ALPHABET[(triplet >> 18) & 0x3f]! +
      BASE64URL_ALPHABET[(triplet >> 12) & 0x3f]! +
      BASE64URL_ALPHABET[(triplet >> 6) & 0x3f]! +
      BASE64URL_ALPHABET[triplet & 0x3f]!;
  }
  const remaining = bytes.length - i;
  if (remaining === 1) {
    const b0 = bytes[i]!;
    out +=
      BASE64URL_ALPHABET[(b0 >> 2) & 0x3f]! +
      BASE64URL_ALPHABET[(b0 << 4) & 0x3f]!;
  } else if (remaining === 2) {
    const b0 = bytes[i]!;
    const b1 = bytes[i + 1]!;
    out +=
      BASE64URL_ALPHABET[(b0 >> 2) & 0x3f]! +
      BASE64URL_ALPHABET[((b0 << 4) | (b1 >> 4)) & 0x3f]! +
      BASE64URL_ALPHABET[(b1 << 2) & 0x3f]!;
  }
  return out;
}

function randomBase64Url(byteLength: number): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return base64UrlEncode(bytes);
}

export function generateCodeVerifier(byteLength = 32): string {
  if (!Number.isInteger(byteLength) || byteLength < 32 || byteLength > 96) {
    throw new RangeError(
      "PKCE code verifier byteLength must be an integer between 32 and 96",
    );
  }
  return randomBase64Url(byteLength);
}

export async function generateCodeChallenge(verifier: string): Promise<string> {
  const data = new TextEncoder().encode(verifier);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return base64UrlEncode(new Uint8Array(digest));
}

export function generateOAuthState(): string {
  return randomBase64Url(24);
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
  signal?: AbortSignal;
  timeoutMs?: number;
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
    signal: composeFetchSignal(options.signal, options.timeoutMs),
  });

  if (!res.ok) {
    const rawErrText = await res.text().catch(() => "");
    const errSnippet = rawErrText.slice(0, MAX_ERROR_BODY_LENGTH);
    throw new Error(
      `OAuth token exchange failed (${res.status}): ${errSnippet || res.statusText}`,
    );
  }

  return OAuthTokenResponseSchema.parse(await res.json());
}
