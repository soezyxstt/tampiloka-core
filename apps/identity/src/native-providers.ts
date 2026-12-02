import { importPKCS8, SignJWT } from "jose";

export type NativeProvider = "fcm" | "apns";
export type NativeOrderNotice = { title: string; body: string; eventId: string };
export type ProviderResult = "delivered" | "invalid" | "retry";

type FcmConfig = { projectId: string; clientEmail: string; privateKey: string };
export type ApnsConfig = { teamId: string; keyId: string; privateKey: string; topic: string; sandbox: boolean };

export type ApnsTransport = (host: string, token: string, headers: Record<string, string>, body: string) => Promise<number>;

export interface NativeDeliveryOptions {
  publisherKey?: string;
  fcm?: FcmConfig;
  apns?: ApnsConfig;
  apnsRegistration?: boolean;
  apnsTransport?: ApnsTransport;
}

export function nativeDeliveryOptions(env: {
  NATIVE_PUSH_PUBLISHER_KEY?: string;
  NATIVE_FCM_PROJECT_ID?: string;
  NATIVE_FCM_CLIENT_EMAIL?: string;
  NATIVE_FCM_PRIVATE_KEY?: string;
  NATIVE_APNS_TEAM_ID?: string;
  NATIVE_APNS_KEY_ID?: string;
  NATIVE_APNS_PRIVATE_KEY?: string;
  NATIVE_APNS_ENVIRONMENT?: string;
  NATIVE_APNS_EXTERNAL_DISPATCHER?: string;
}, apnsTransport?: ApnsTransport): NativeDeliveryOptions {
  return {
    publisherKey: env.NATIVE_PUSH_PUBLISHER_KEY,
    apnsRegistration: env.NATIVE_APNS_EXTERNAL_DISPATCHER === "true",
    apnsTransport,
    fcm: env.NATIVE_FCM_PROJECT_ID && env.NATIVE_FCM_CLIENT_EMAIL && env.NATIVE_FCM_PRIVATE_KEY ? {
      projectId: env.NATIVE_FCM_PROJECT_ID,
      clientEmail: env.NATIVE_FCM_CLIENT_EMAIL,
      privateKey: env.NATIVE_FCM_PRIVATE_KEY,
    } : undefined,
    apns: env.NATIVE_APNS_TEAM_ID && env.NATIVE_APNS_KEY_ID && env.NATIVE_APNS_PRIVATE_KEY &&
      (env.NATIVE_APNS_ENVIRONMENT === "sandbox" || env.NATIVE_APNS_ENVIRONMENT === "production") ? {
      teamId: env.NATIVE_APNS_TEAM_ID,
      keyId: env.NATIVE_APNS_KEY_ID,
      privateKey: env.NATIVE_APNS_PRIVATE_KEY,
      topic: "site.tampiloka.app",
      sandbox: env.NATIVE_APNS_ENVIRONMENT === "sandbox",
    } : undefined,
  };
}

type CachedToken = { value: string; validUntil: number };
const fcmTokens = new WeakMap<FcmConfig, Promise<CachedToken>>();
const apnsTokens = new WeakMap<ApnsConfig, Promise<CachedToken>>();
const GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token";

async function cachedToken<T extends object>(cache: WeakMap<T, Promise<CachedToken>>, config: T, mint: () => Promise<CachedToken>) {
  let lookup = cache.get(config);
  if (lookup) {
    const entry = await lookup;
    if (entry.validUntil > Date.now()) return entry.value;
  }
  lookup = mint();
  cache.set(config, lookup);
  try {
    return (await lookup).value;
  } catch (error) {
    if (cache.get(config) === lookup) cache.delete(config);
    throw error;
  }
}

async function sendFcm(config: FcmConfig, token: string, notice: NativeOrderNotice): Promise<ProviderResult> {
  const bearer = await cachedToken(fcmTokens, config, async () => {
    const signingKey = await importPKCS8(config.privateKey, "RS256");
    const assertion = await new SignJWT({ scope: "https://www.googleapis.com/auth/firebase.messaging" })
      .setProtectedHeader({ alg: "RS256" }).setIssuer(config.clientEmail).setAudience(GOOGLE_TOKEN_URL)
      .setIssuedAt().setExpirationTime("30m").sign(signingKey);
    const response = await fetch(GOOGLE_TOKEN_URL, {
      method: "POST", redirect: "error", signal: AbortSignal.timeout(8_000),
      body: new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion }),
    });
    const body = await response.json() as { access_token?: string; expires_in?: number };
    if (!response.ok || !body.access_token || !body.expires_in) throw new Error("FCM_OAUTH_UNAVAILABLE");
    return { value: body.access_token, validUntil: Date.now() + Math.max(0, body.expires_in - 60) * 1_000 };
  });
  const response = await fetch(`https://fcm.googleapis.com/v1/projects/${encodeURIComponent(config.projectId)}/messages:send`, {
    method: "POST", redirect: "error", signal: AbortSignal.timeout(8_000),
    headers: { authorization: `Bearer ${bearer}`, "content-type": "application/json" },
    body: JSON.stringify({ message: {
      token, notification: { title: notice.title, body: notice.body },
      data: { type: "order.accepted", eventId: notice.eventId },
      android: { priority: "high", ttl: "300s", notification: { tag: notice.eventId } },
    } }),
  });
  if (response.ok) return "delivered";
  const error = await response.json().catch(() => null) as { error?: { details?: { errorCode?: string }[] } } | null;
  if (error?.error?.details?.some(detail => detail.errorCode === "UNREGISTERED")) return "invalid";
  return "retry";
}

async function sendApns(config: ApnsConfig, transport: ApnsTransport, token: string, notice: NativeOrderNotice): Promise<ProviderResult> {
  const bearer = await cachedToken(apnsTokens, config, async () => {
    const key = await importPKCS8(config.privateKey, "ES256");
    const value = await new SignJWT({}).setProtectedHeader({ alg: "ES256", kid: config.keyId })
      .setIssuer(config.teamId).setIssuedAt().sign(key);
    return { value, validUntil: Date.now() + 45 * 60_000 };
  });
  const host = config.sandbox ? "api.sandbox.push.apple.com" : "api.push.apple.com";
  const status = await transport(host, token, {
    authorization: `bearer ${bearer}`, "content-type": "application/json",
    "apns-topic": config.topic, "apns-push-type": "alert", "apns-priority": "10",
    "apns-collapse-id": notice.eventId,
    "apns-expiration": String(Math.floor(Date.now() / 1_000) + 300),
  }, JSON.stringify({ aps: { alert: { title: notice.title, body: notice.body }, sound: "default" },
    type: "order.accepted", eventId: notice.eventId }));
  if (status === 200) return "delivered";
  if (status === 410) return "invalid";
  return "retry";
}

export async function deliverNativeNotice(
  opts: NativeDeliveryOptions, provider: NativeProvider, token: string, notice: NativeOrderNotice,
): Promise<ProviderResult> {
  try {
    if (provider === "fcm" && opts.fcm) return await sendFcm(opts.fcm, token, notice);
    if (provider === "apns" && opts.apns && opts.apnsTransport) return await sendApns(opts.apns, opts.apnsTransport, token, notice);
  } catch {
    // Provider errors may contain credentials or tokens. Retry using the delivery record.
  }
  return "retry";
}
