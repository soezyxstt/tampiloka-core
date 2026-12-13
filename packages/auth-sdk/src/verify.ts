import {
  createLocalJWKSet,
  createRemoteJWKSet,
  jwtVerify,
  type JSONWebKeySet,
} from "jose";
import {
  AccessIntrospectResponseSchema,
  TampilokaJwtClaimsSchema,
  type AccessIntrospectResponse,
  type TampilokaJwtClaims,
  type TampilokaRole,
} from "@tampiloka/contracts";
import { composeFetchSignal, DEFAULT_FETCH_TIMEOUT_MS } from "./fetch-signal.js";

const DEFAULT_ALLOWED_ALGORITHMS = ["EdDSA", "RS256", "ES256"];
const DEFAULT_CLOCK_TOLERANCE_SECONDS = 30;
const DEFAULT_INTROSPECTION_CACHE_TTL_MS = 10_000;
const DEFAULT_INTROSPECTION_CACHE_MAX_ENTRIES = 1_000;
const DEFAULT_JWKS_COOLDOWN_MS = 30_000;
const DEFAULT_JWKS_CACHE_MAX_AGE_MS = 600_000;
const DEFAULT_JWKS_TIMEOUT_MS = 5_000;
const MAX_REMOTE_JWKS_ENTRIES = 64;

const remoteJwksCache = new Map<string, ReturnType<typeof createRemoteJWKSet>>();

function getMemoizedRemoteJWKSet(
  jwksUrl: string,
  options: {
    cooldownDuration: number;
    cacheMaxAge: number;
    timeoutDuration: number;
  },
): ReturnType<typeof createRemoteJWKSet> {
  const url = new URL(jwksUrl);
  const cacheKey = `${url.href}|${options.cooldownDuration}|${options.cacheMaxAge}|${options.timeoutDuration}`;
  const existing = remoteJwksCache.get(cacheKey);
  if (existing) return existing;

  if (remoteJwksCache.size >= MAX_REMOTE_JWKS_ENTRIES) {
    const oldestKey = remoteJwksCache.keys().next().value;
    if (oldestKey !== undefined) {
      remoteJwksCache.delete(oldestKey);
    }
  }

  const jwks = createRemoteJWKSet(url, {
    cooldownDuration: options.cooldownDuration,
    cacheMaxAge: options.cacheMaxAge,
    timeoutDuration: options.timeoutDuration,
  });
  remoteJwksCache.set(cacheKey, jwks);
  return jwks;
}

export interface TampilokaVerifierOptions {
  issuer: string;
  jwksUrl?: string;
  localJwks?: JSONWebKeySet;
  audience?: string | string[];
  algorithms?: string[];
  clockTolerance?: number | string;
  introspectUrl?: string;
  introspectionApiKey?: string;
  introspectionTimeoutMs?: number;
  introspectionCacheTtlMs?: number;
  introspectionCacheMaxEntries?: number;
  jwksCooldownDurationMs?: number;
  jwksCacheMaxAgeMs?: number;
  jwksTimeoutDurationMs?: number;
  fetchImpl?: typeof fetch;
}

export function extractBearerToken(
  headers:
    | Pick<Headers, "get">
    | Record<string, string | string[] | undefined>,
): string | null {
  let raw: string | string[] | null | undefined;
  if (typeof (headers as Pick<Headers, "get">).get === "function") {
    raw = (headers as Pick<Headers, "get">).get("authorization");
  } else {
    const record = headers as Record<string, string | string[] | undefined>;
    raw = record.authorization ?? record.Authorization;
  }
  if (Array.isArray(raw)) raw = raw[0];
  if (!raw) return null;
  const match = /^Bearer\s+(.+)$/i.exec(raw.trim());
  return match ? match[1]!.trim() : null;
}

function buildIntrospectionCacheKey(params: {
  userId: string;
  organizationId: string;
  outletId?: string | null;
  serviceInstanceId?: string | null;
  allowedRoles?: TampilokaRole[];
  requiredPermission?: string;
}): string {
  const sortedRoles = params.allowedRoles
    ? [...params.allowedRoles].sort()
    : null;
  return JSON.stringify([
    params.userId,
    params.organizationId,
    params.outletId ?? null,
    params.serviceInstanceId ?? null,
    sortedRoles,
    params.requiredPermission ?? null,
  ]);
}

export function createTampilokaVerifier(options: TampilokaVerifierOptions) {
  const normalizedIssuer = options.issuer.replace(/\/+$/, "");
  const allowedAlgorithms = options.algorithms ?? DEFAULT_ALLOWED_ALGORITHMS;
  const clockTolerance = options.clockTolerance ?? DEFAULT_CLOCK_TOLERANCE_SECONDS;
  const defaultTimeoutMs = options.introspectionTimeoutMs ?? DEFAULT_FETCH_TIMEOUT_MS;
  const cacheTtlMs = options.introspectionCacheTtlMs ?? DEFAULT_INTROSPECTION_CACHE_TTL_MS;
  const cacheMaxEntries = Math.max(
    1,
    options.introspectionCacheMaxEntries ?? DEFAULT_INTROSPECTION_CACHE_MAX_ENTRIES,
  );

  const jwks = options.localJwks
    ? createLocalJWKSet(options.localJwks)
    : getMemoizedRemoteJWKSet(
        options.jwksUrl ?? `${normalizedIssuer}/.well-known/jwks.json`,
        {
          cooldownDuration: options.jwksCooldownDurationMs ?? DEFAULT_JWKS_COOLDOWN_MS,
          cacheMaxAge: options.jwksCacheMaxAgeMs ?? DEFAULT_JWKS_CACHE_MAX_AGE_MS,
          timeoutDuration: options.jwksTimeoutDurationMs ?? DEFAULT_JWKS_TIMEOUT_MS,
        },
      );
  const fetchFn = options.fetchImpl ?? fetch;

  const introspectionCache = new Map<
    string,
    { expiresAt: number; value: AccessIntrospectResponse }
  >();
  const inFlightIntrospections = new Map<string, Promise<AccessIntrospectResponse>>();

  async function verifyAccessToken(token: string): Promise<TampilokaJwtClaims> {
    const { payload } = await jwtVerify(token, jwks, {
      issuer: normalizedIssuer,
      audience: options.audience,
      algorithms: allowedAlgorithms,
      clockTolerance,
    });
    const claims = TampilokaJwtClaimsSchema.parse(payload);
    if (typeof claims.exp !== "number" || !Number.isFinite(claims.exp)) {
      throw new Error("JWT missing required exp claim");
    }
    return claims;
  }

  async function executeIntrospectRequest(
    bodyParams: {
      userId: string;
      organizationId: string;
      outletId?: string | null;
      serviceInstanceId?: string | null;
      allowedRoles?: TampilokaRole[];
      requiredPermission?: string;
    },
    signal?: AbortSignal,
    timeoutMs?: number,
  ): Promise<AccessIntrospectResponse> {
    const url =
      options.introspectUrl ?? `${normalizedIssuer}/v1/access/introspect`;
    const headers: Record<string, string> = {
      "content-type": "application/json",
    };
    if (options.introspectionApiKey) {
      headers["x-tampiloka-introspect-key"] = options.introspectionApiKey;
    }

    const res = await fetchFn(url, {
      method: "POST",
      headers,
      body: JSON.stringify(bodyParams),
      signal: composeFetchSignal(signal, timeoutMs ?? defaultTimeoutMs),
    });
    if (!res.ok) {
      throw new Error(`Introspection request failed (${res.status})`);
    }
    return AccessIntrospectResponseSchema.parse(await res.json());
  }

  function cacheActiveIntrospection(
    cacheKey: string,
    result: AccessIntrospectResponse,
  ): void {
    if (!result.active || cacheTtlMs <= 0) return;
    if (introspectionCache.size >= cacheMaxEntries && !introspectionCache.has(cacheKey)) {
      const oldestKey = introspectionCache.keys().next().value;
      if (oldestKey !== undefined) {
        introspectionCache.delete(oldestKey);
      }
    }
    introspectionCache.set(cacheKey, {
      expiresAt: Date.now() + cacheTtlMs,
      value: result,
    });
  }

  async function introspectAccess(params: {
    userId: string;
    organizationId: string;
    outletId?: string | null;
    serviceInstanceId?: string | null;
    allowedRoles?: TampilokaRole[];
    requiredPermission?: string;
    signal?: AbortSignal;
    timeoutMs?: number;
  }): Promise<AccessIntrospectResponse> {
    const { signal, timeoutMs, ...bodyParams } = params;
    const cacheKey = buildIntrospectionCacheKey(bodyParams);

    if (cacheTtlMs > 0) {
      const cached = introspectionCache.get(cacheKey);
      if (cached) {
        if (Date.now() < cached.expiresAt) {
          return cached.value;
        }
        introspectionCache.delete(cacheKey);
      }
    }

    if (signal) {
      const result = await executeIntrospectRequest(bodyParams, signal, timeoutMs);
      cacheActiveIntrospection(cacheKey, result);
      return result;
    }

    const existingInFlight = inFlightIntrospections.get(cacheKey);
    if (existingInFlight) {
      return existingInFlight;
    }

    const requestPromise = executeIntrospectRequest(bodyParams, undefined, timeoutMs)
      .then((result) => {
        cacheActiveIntrospection(cacheKey, result);
        return result;
      })
      .finally(() => {
        inFlightIntrospections.delete(cacheKey);
      });

    inFlightIntrospections.set(cacheKey, requestPromise);
    return requestPromise;
  }

  async function verifyRequestAccess(
    request: Request,
    scope: {
      organizationId: string;
      outletId?: string | null;
      serviceInstanceId?: string | null;
      allowedRoles?: TampilokaRole[];
      requiredPermission?: string;
      checkRevocation?: boolean;
      signal?: AbortSignal;
      timeoutMs?: number;
    },
  ): Promise<
    | { ok: true; claims: TampilokaJwtClaims; access?: AccessIntrospectResponse }
    | { ok: false; status: 401 | 403 | 503; error: string }
  > {
    const token = extractBearerToken(request.headers);
    if (!token) {
      return { ok: false, status: 401, error: "MISSING_BEARER_TOKEN" };
    }

    let claims: TampilokaJwtClaims;
    try {
      claims = await verifyAccessToken(token);
    } catch {
      return { ok: false, status: 401, error: "INVALID_ACCESS_TOKEN" };
    }

    if (scope.checkRevocation !== false) {
      let access: AccessIntrospectResponse;
      try {
        access = await introspectAccess({
          userId: claims.sub,
          organizationId: scope.organizationId,
          outletId: scope.outletId ?? null,
          serviceInstanceId: scope.serviceInstanceId ?? null,
          allowedRoles: scope.allowedRoles,
          requiredPermission: scope.requiredPermission,
          signal: scope.signal,
          timeoutMs: scope.timeoutMs,
        });
      } catch {
        return {
          ok: false,
          status: 503,
          error: "INTROSPECTION_UNAVAILABLE",
        };
      }
      if (!access.active) {
        return {
          ok: false,
          status: 403,
          error: access.reason ?? "ACCESS_REVOKED_OR_FORBIDDEN",
        };
      }
      return { ok: true, claims, access };
    }

    return { ok: true, claims };
  }

  return {
    verifyAccessToken,
    introspectAccess,
    verifyRequestAccess,
  };
}
