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

export interface TampilokaVerifierOptions {
  issuer: string;
  jwksUrl?: string;
  localJwks?: JSONWebKeySet;
  audience?: string | string[];
  introspectUrl?: string;
  introspectionApiKey?: string;
  fetchImpl?: typeof fetch;
}

export function extractBearerToken(
  headers: Headers | Record<string, string | undefined>,
): string | null {
  const raw =
    headers instanceof Headers
      ? headers.get("authorization")
      : (headers.authorization ?? headers.Authorization);
  if (!raw) return null;
  const match = /^Bearer\s+(.+)$/i.exec(raw.trim());
  return match ? match[1]!.trim() : null;
}

export function createTampilokaVerifier(options: TampilokaVerifierOptions) {
  const jwks = options.localJwks
    ? createLocalJWKSet(options.localJwks)
    : createRemoteJWKSet(
        new URL(options.jwksUrl ?? `${options.issuer.replace(/\/$/, "")}/.well-known/jwks.json`),
      );
  const fetchFn = options.fetchImpl ?? fetch;

  async function verifyAccessToken(token: string): Promise<TampilokaJwtClaims> {
    const { payload } = await jwtVerify(token, jwks, {
      issuer: options.issuer,
      audience: options.audience,
    });
    return TampilokaJwtClaimsSchema.parse(payload);
  }

  async function introspectAccess(params: {
    userId: string;
    organizationId: string;
    outletId?: string | null;
    serviceInstanceId?: string | null;
    allowedRoles?: TampilokaRole[];
    requiredPermission?: string;
  }): Promise<AccessIntrospectResponse> {
    const url =
      options.introspectUrl ??
      `${options.issuer.replace(/\/$/, "")}/v1/access/introspect`;
    const headers: Record<string, string> = {
      "content-type": "application/json",
    };
    if (options.introspectionApiKey) {
      headers["x-tampiloka-introspect-key"] = options.introspectionApiKey;
    }

    const res = await fetchFn(url, {
      method: "POST",
      headers,
      body: JSON.stringify(params),
    });
    if (!res.ok) {
      throw new Error(`Introspection request failed (${res.status})`);
    }
    return AccessIntrospectResponseSchema.parse(await res.json());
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
    },
  ): Promise<
    | { ok: true; claims: TampilokaJwtClaims; access?: AccessIntrospectResponse }
    | { ok: false; status: 401 | 403; error: string }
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
      const access = await introspectAccess({
        userId: claims.sub,
        organizationId: scope.organizationId,
        outletId: scope.outletId ?? null,
        serviceInstanceId: scope.serviceInstanceId ?? null,
        allowedRoles: scope.allowedRoles,
        requiredPermission: scope.requiredPermission,
      });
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
