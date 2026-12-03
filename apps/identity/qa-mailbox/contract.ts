import { z } from "zod";

export const CAPTURE_URL = "https://qa-mailbox.internal/messages";
export const TAKE_URL = "https://qa-mailbox.internal/messages/take";
export const VERIFICATION_ENDPOINT = "https://auth-staging.tampiloka.site/api/auth/verify-email";
export const MAX_LIFETIME_SECONDS = 600;

export const recipientSchema = z.enum([
  "qa-owner@tampiloka.invalid",
  "qa-cashier@tampiloka.invalid",
  "qa-outside@tampiloka.invalid",
]);

export const inboxRequest = z.object({ recipient: recipientSchema }).strict();
export const captureRequest = inboxRequest.extend({ verificationUrl: z.string() });

const claimsSchema = z.object({
  email: recipientSchema,
  iat: z.number().int(),
  exp: z.number().int(),
}).strict();

export interface VerificationMessage {
  token: string;
  issuedAt: number;
  expiresAt: number;
}

export function parseVerificationUrl(value: string, recipient: string): VerificationMessage | undefined {
  if (!value.startsWith(`${VERIFICATION_ENDPOINT}?`)) return;
  const url = new URL(value);
  if (url.hash || url.searchParams.getAll("token").length !== 1 ||
      url.searchParams.getAll("callbackURL").length > 1 ||
      [...url.searchParams.keys()].some((key) => key !== "token" && key !== "callbackURL")) return;

  const token = url.searchParams.get("token");
  if (!token || !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{43}$/.test(token)) return;

  // The service binding controls delivery. Better Auth alone verifies the signature on redemption.
  const [header, payload] = token.split(".");
  try {
    const decode = (part: string) => JSON.parse(atob(part.replace(/-/g, "+").replace(/_/g, "/")));
    if (decode(header)?.alg !== "HS256") return;
    const claims = claimsSchema.safeParse(decode(payload));
    if (!claims.success || claims.data.email !== recipient) return;

    const { iat, exp } = claims.data;
    const now = Math.floor(Date.now() / 1000);
    if (iat > now + 10 || exp <= now || exp <= iat || exp - iat > MAX_LIFETIME_SECONDS) return;
    return { token, issuedAt: iat, expiresAt: 1000 * Math.min(exp, now + MAX_LIFETIME_SECONDS) };
  } catch {
    return;
  }
}

export function verificationUrl(token: string): string {
  const url = new URL(VERIFICATION_ENDPOINT);
  url.searchParams.set("token", token);
  return url.href;
}

export async function readJson(request: Request): Promise<unknown> {
  const contentType = request.headers.get("content-type")?.split(";")[0].trim().toLowerCase();
  if (contentType !== "application/json" || !request.body) return;

  const reader = request.body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false });
  let text = "";
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) return JSON.parse(text + decoder.decode());
      size += value.byteLength;
      if (size > 4096) return;
      text += decoder.decode(value, { stream: true });
    }
  } catch {
    return;
  } finally {
    void reader.cancel().catch(() => {});
  }
}
