import { Hono } from "hono";
import { createInteractiveAuthPages, createPasswordResetPages, type InteractiveAuthOptions } from "./interactive-auth.js";
import { cors } from "hono/cors";
import { bodyLimit } from "hono/body-limit";
import { and, eq, inArray, isNull, sql } from "drizzle-orm";
import { createLocalJWKSet, decodeProtectedHeader, jwtVerify, type JSONWebKeySet } from "jose";
import {
  oauthProviderAuthServerMetadata,
  oauthProviderOpenIdConfigMetadata,
} from "@better-auth/oauth-provider";
import {
  AccessIntrospectRequestSchema,
  CreateInvitationInputSchema,
  CreateOrganizationInputSchema,
  CreateOutletInputSchema,
  CreateRoleAssignmentInputSchema,
  CreateServiceInstanceInputSchema,
  WorkspaceFeedbackInputSchema,
  canRevokeRole,
  evaluateRoleAccess,
  evaluateRoleGrantPermission,
  getPrimaryRoleForOrganization,
  resolvePostLoginDestination,
  type EntityStatus,
  type RoleAssignment,
  type ServiceType,
  type TampilokaRole,
  type WorkspaceContext,
  type WorkspaceEntry,
} from "@tampiloka/contracts";
import { createNativeDeliveryRoutes } from "./native-delivery.js";
import type { NativeDeliveryOptions } from "./native-providers.js";
import type { IdentityAuth } from "./auth.js";
import {
  ClientLandingInput,
  ClientLandingProjectId,
  ClientLandingServiceType,
  ClientLandingOutletSlug,
  isClientLandingOrigin,
  LandingRegistrationError,
  matchesProvisioningKey,
  registerClientLanding,
} from "./client-landings.js";
import type { IdentityDb } from "./db/index.js";
import { createInternalAdmin } from "./internal-admin.js";
import {
  claimServiceDomain,
  ServiceHostnameConflictError,
  serviceHostname,
  serviceHostnameIsClaimed,
} from "./service-hosts.js";
import { isTrustedWriteOrigin, readInput } from "./request.js";
import { generateIdentityId as generateId, isActiveWorkspaceScope } from "./workspace-directory.js";
import { getWorkspaceFeatures } from "./workspace-features.js";
import { issueWorkspaceInvitation } from "./workspace-invitations.js";
import { revokeWorkspaceRole } from "./workspace-role-revocation.js";
import { isNativeOrigin, isPortalReady, WORKSPACE_SCOPE, type PortalConfig } from "./portal.js";
import {
  invitations,
  memberships,
  organizations,
  outlets,
  roleAssignments,
  serviceInstances,
  user as userTable,
  workspaceFeedback,
  workspaceFeedbackScreenshots,
} from "./db/schema.js";

export interface CreateIdentityAppOptions {
  db: IdentityDb;
  auth: IdentityAuth;
  issuer?: string;
  portal?: PortalConfig;
  interactiveAuth?: InteractiveAuthOptions;
  /**
   * Portal login destination for the password-reset pages' back-to-sign-in
   * link when interactive auth (staging sign-in) is not mounted. Interactive
   * auth's own `loginPage` takes precedence when both are supplied; without
   * either, the Portal `/auth/start` URL is used.
   */
  loginPage?: string;
  workerVersion?: string;
  trustedOrigins?: string[];
  /**
   * Allowed origins/host patterns for `service_instances.baseUrl` registration.
   * Prevents untrusted external servers from being registered as Tampiloka services
   * that would receive Bearer tokens from native/web clients.
   */
  trustedServiceOrigins?: string[];
  clientLandingDomainSuffixes?: string[];
  clientLandingProvisioningKey?: string;
  introspectionApiKey?: string;
  nativeDelivery?: NativeDeliveryOptions;
  /** Require verified email before accepting invitations (defaults to true). */
  requireVerifiedEmailForInvites?: boolean;
  /** Optional in-isolate TTL (ms) for `/ready` probe caching (0 disables caching). */
  readyCacheTtlMs?: number;
}

function isNativeTokenRoute(path: string): boolean {
  return path === "/api/auth/oauth2/token" || path === "/api/auth/oauth2/revoke";
}

function safeParseJson<T>(raw: string, fallback: T): T {
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function mapRoleRow(
  row: typeof roleAssignments.$inferSelect,
): RoleAssignment {
  return {
    id: row.id,
    userId: row.userId,
    organizationId: row.organizationId,
    outletId: row.outletId ?? null,
    serviceInstanceId: row.serviceInstanceId ?? null,
    role: row.role as TampilokaRole,
    permissions: safeParseJson<string[]>(row.permissionsJson, []),
    revokedAt: row.revokedAt ?? null,
  };
}

export function isTrustedServiceUrl(
  rawUrl: string,
  allowedOrigins?: string[],
): boolean {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return false;
  }

  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return false;
  }

  // If explicit allowlist is provided, require exact origin match or subdomain match (*.tampiloka.site)
  const rules =
    allowedOrigins && allowedOrigins.length > 0
      ? allowedOrigins
      : ["https://*.tampiloka.site", "http://127.0.0.1:*", "http://localhost:*"];

  for (const rule of rules) {
    if (rule === parsed.origin) return true;
    if (rule.startsWith("https://*.")) {
      const suffix = rule.slice("https://*".length); // e.g. ".tampiloka.site"
      if (parsed.protocol === "https:" && parsed.hostname.endsWith(suffix)) {
        return true;
      }
    }
    if (rule.endsWith(":*")) {
      const prefix = rule.slice(0, -2);
      if (`${parsed.protocol}//${parsed.hostname}` === prefix) {
        return true;
      }
    }
  }
  return false;
}

export function createIdentityApp(options: CreateIdentityAppOptions) {
  const { db, auth } = options;
  const requireVerifiedEmailForInvites =
    options.requireVerifiedEmailForInvites ?? true;
  const readyCacheTtlMs = options.readyCacheTtlMs ?? 0;
  const app = new Hono();
  app.onError((error, c) => {
    const rawStatus = (error as unknown as { status?: unknown })?.status;
    const status = typeof rawStatus === "number" ? rawStatus : 500;
    if (status === 413) {
      return c.json({ error: "PAYLOAD_TOO_LARGE" }, 413);
    }
    console.error("IDENTITY_UNHANDLED_ERROR", {
      method: c.req.method,
      path: c.req.path,
      name: error instanceof Error ? error.name : "Error",
    });
    return c.json({ error: "INTERNAL_SERVER_ERROR" }, 500);
  });

  const v1JsonBodyLimit = bodyLimit({
    maxSize: 32_768,
    onError: (c) => c.json({ error: "PAYLOAD_TOO_LARGE" }, 413),
  });

  const nativeCors = cors({
    origin: (origin) => isNativeOrigin(origin) ? origin : "",
    allowHeaders: ["Content-Type", "Authorization"],
    allowMethods: ["GET", "POST", "DELETE", "OPTIONS"],
  });
  const allowedWebOrigins = options.trustedOrigins ?? [];
  const webCors = cors({
      origin: (origin) => {
        if (!origin) return "";
        return allowedWebOrigins.includes(origin) ? origin : "";
      },
      credentials: true,
      allowHeaders: [
        "Content-Type",
        "Authorization",
        "x-tampiloka-introspect-key",
      ],
      allowMethods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
  });
  app.use("*", async (c, next) => {
    if (!isNativeOrigin(c.req.header("Origin"))) return webCors(c, next);
    const method = c.req.method === "OPTIONS" ? c.req.header("Access-Control-Request-Method") : c.req.method;
    const permitted = (isNativeTokenRoute(c.req.path) && method === "POST") ||
      (c.req.path === "/v1/me/workspaces" && method === "GET") ||
      (c.req.path === "/v1/native/orders" && method === "GET") ||
      (c.req.path === "/v1/native/devices" && method === "POST") ||
      (method === "DELETE" && /^\/v1\/native\/devices\/[\da-f-]+$/i.test(c.req.path)) ||
      (method === "POST" && /^\/v1\/organizations\/[^/]+\/feedback$/.test(c.req.path));
    if (!permitted) return c.json({ error: "FORBIDDEN" }, 403);
    return nativeCors(c, async () => {
      if (c.req.header("Cookie")) {
        c.res = c.json({ error: "UNAUTHORIZED" }, 401);
        return;
      }
      await next();
    });
  });

  app.get("/health", (c) =>
    c.json({ ok: true, service: "tampiloka-identity" }),
  );

  let readyCache: { ok: boolean; expiresAt: number } | null = null;
  let readyInFlight: Promise<boolean> | null = null;

  async function checkReady(): Promise<boolean> {
    const now = Date.now();
    if (readyCacheTtlMs > 0 && readyCache && readyCache.expiresAt > now) {
      return readyCache.ok;
    }
    if (!readyInFlight) {
      readyInFlight = (async () => {
        try {
          if (options.portal) {
            return await isPortalReady(db, options.portal);
          }
          const row = await db.get<{ ready: number }>(sql`SELECT 1 AS ready`);
          return row?.ready === 1;
        } catch {
          return false;
        }
      })().finally(() => {
        readyInFlight = null;
      });
    }
    const ok = await readyInFlight;
    if (readyCacheTtlMs > 0) {
      readyCache = { ok, expiresAt: Date.now() + readyCacheTtlMs };
    }
    return ok;
  }

  app.get("/ready", async (c) => {
    c.header("Cache-Control", "no-store");
    if (options.workerVersion) c.header("X-Tampiloka-Worker-Version", options.workerVersion);
    if (await checkReady()) {
      return c.json({ ok: true, service: "tampiloka-identity" });
    }
    return c.json({ ok: false, service: "tampiloka-identity" }, 503);
  });

  function withJwksCacheControl(response: Response): Response {
    if (!response.ok) return response;
    const headers = new Headers(response.headers);
    headers.set("Cache-Control", "public, max-age=300");
    return new Response(response.body, {
      status: response.status,
      statusText: response.statusText,
      headers,
    });
  }

  const openIdMetadata = oauthProviderOpenIdConfigMetadata(auth);
  const oauthMetadata = oauthProviderAuthServerMetadata(auth);
  app.get("/.well-known/openid-configuration", (c) => openIdMetadata(c.req.raw));
  app.get("/.well-known/oauth-authorization-server", (c) => oauthMetadata(c.req.raw));

  // Standard OIDC JWKS discovery alias
  app.get("/.well-known/jwks.json", async (c) => {
    const url = new URL(c.req.url);
    url.pathname = "/api/auth/jwks";
    const req = new Request(url.toString(), {
      method: "GET",
      headers: c.req.raw.headers,
    });
    return withJwksCacheControl(await auth.handler(req));
  });

  if (options.portal && options.interactiveAuth) {
    // Includes /forgot-password and /reset-password in every configuration;
    // /sign-in and /consent inside this set remain gated on deployCli (see
    // interactive-auth.ts), so production hosts do not serve them.
    app.route("/", createInteractiveAuthPages(auth, options.portal, db, options.interactiveAuth));
  } else if (options.portal) {
    // A configured portal without interactive auth (production) still needs
    // the password-reset pages: transactional reset emails link to
    // `${BETTER_AUTH_URL}/reset-password` on this host.
    app.route("/", createPasswordResetPages(auth, options.portal, {
      loginPage: options.loginPage,
    }));
  }

  // Better Auth endpoints (sign-in, sign-up, session, OAuth 2.1, JWKS)
  app.all("/api/auth/*", async (c) => {
    const isJwksGet = c.req.method === "GET" && c.req.path === "/api/auth/jwks";
    if (!isNativeOrigin(c.req.header("Origin"))) {
      const response = await auth.handler(c.req.raw);
      return isJwksGet ? withJwksCacheControl(response) : response;
    }
    // Native token/revoke requests use public-client PKCE credentials. The
    // exact Origin and absence of cookies were checked before this handler.
    const headers = new Headers(c.req.raw.headers);
    headers.delete("Origin");
    const response = await auth.handler(new Request(c.req.raw, { headers }));
    return isJwksGet ? withJwksCacheControl(response) : response;
  });

  const JWKS_CACHE_TTL_MS = 120_000;
  const JWKS_UNKNOWN_KID_REFRESH_COOLDOWN_MS = 5_000;
  type CachedJwks = {
    localJwkSet: ReturnType<typeof createLocalJWKSet>;
    kids: Set<string>;
    fetchedAt: number;
  };
  let cachedJwks: CachedJwks | null = null;
  let jwksInFlight: Promise<CachedJwks | null> | null = null;

  async function fetchJwks(reqUrl: string): Promise<CachedJwks | null> {
    if (!jwksInFlight) {
      jwksInFlight = (async () => {
        const jwksUrl = new URL("/api/auth/jwks", reqUrl);
        const jwksRes = await auth.handler(
          new Request(jwksUrl.toString(), { method: "GET" }),
        );
        if (!jwksRes.ok) return null;
        const jwks = (await jwksRes.json()) as JSONWebKeySet;
        const kids = new Set(
          (jwks.keys ?? [])
            .map((key) => key.kid)
            .filter((kid): kid is string => typeof kid === "string" && kid.length > 0),
        );
        const entry: CachedJwks = {
          localJwkSet: createLocalJWKSet(jwks),
          kids,
          fetchedAt: Date.now(),
        };
        cachedJwks = entry;
        return entry;
      })().finally(() => {
        jwksInFlight = null;
      });
    }
    return jwksInFlight;
  }

  async function getJwksForToken(reqUrl: string, kid: string | undefined): Promise<CachedJwks | null> {
    const now = Date.now();
    if (cachedJwks && now - cachedJwks.fetchedAt < JWKS_CACHE_TTL_MS) {
      if (!kid || cachedJwks.kids.has(kid)) {
        return cachedJwks;
      }
      if (now - cachedJwks.fetchedAt < JWKS_UNKNOWN_KID_REFRESH_COOLDOWN_MS) {
        return cachedJwks;
      }
    }
    return fetchJwks(reqUrl);
  }

  /**
   * Authenticates caller via EITHER:
   * 1. Cookie session (`auth.api.getSession`), OR
   * 2. OAuth / JWT `Authorization: Bearer <jwt>` verified against Better Auth's live JWKS!
   */
  async function requireAuthenticatedUser(req: Request): Promise<{
    user: {
      id: string;
      email: string;
      name: string;
      image: string | null;
      emailVerified: boolean;
    };
  } | null> {
    // 1. Check Bearer JWT first if present
    const authHeader = req.headers.get("authorization");
    if (authHeader && /^Bearer\s+/i.test(authHeader)) {
      const issuer = options.portal?.issuer ?? options.issuer;
      if (!issuer) return null;
      const token = authHeader.replace(/^Bearer\s+/i, "").trim();
      try {
        const header = decodeProtectedHeader(token);
        const jwksEntry = await getJwksForToken(req.url, header.kid);
        if (!jwksEntry) return null;
        const { payload } = await jwtVerify(token, jwksEntry.localJwkSet, {
          issuer,
          audience: issuer,
          typ: "at+jwt",
        });
        if (
          typeof payload.scope !== "string" || !payload.scope.split(" ").includes(WORKSPACE_SCOPE)
        ) return null;
        if (typeof payload.sub !== "string" || !payload.sub) return null;

        const [dbUser] = await db
          .select({
            id: userTable.id,
            email: userTable.email,
            name: userTable.name,
            image: userTable.image,
            emailVerified: userTable.emailVerified,
          })
          .from(userTable)
          .where(eq(userTable.id, payload.sub));
        if (!dbUser) return null;

        return {
          user: {
            id: dbUser.id,
            email: dbUser.email,
            name: dbUser.name,
            image: dbUser.image ?? null,
            emailVerified: Boolean(dbUser.emailVerified),
          },
        };
      } catch {
        return null;
      }
    }

    if (isNativeOrigin(req.headers.get("origin"))) return null;
    // 2. Fallback to Better Auth cookie session
    const session = await auth.api.getSession({ headers: req.headers });
    if (!session?.user) return null;
    return {
      user: {
        id: session.user.id,
        email: session.user.email,
        name: session.user.name,
        image: session.user.image ?? null,
        emailVerified: Boolean(session.user.emailVerified),
      },
    };
  }

  app.route("/v1/native", createNativeDeliveryRoutes(db, options.nativeDelivery ?? {}, async request => {
    if (!/^Bearer\s+\S+$/i.test(request.headers.get("authorization") ?? "")) return null;
    return (await requireAuthenticatedUser(request))?.user.id ?? null;
  }));

  async function getUserRoleAssignments(
    userId: string,
    organizationId?: string,
    database: Pick<IdentityDb, "select"> = db,
  ): Promise<RoleAssignment[]> {
    const rows = await database
      .select({ assignment: roleAssignments })
      .from(roleAssignments)
      .innerJoin(memberships, and(
        eq(memberships.organizationId, roleAssignments.organizationId),
        eq(memberships.userId, roleAssignments.userId),
        eq(memberships.status, "active"),
      ))
      .innerJoin(organizations, and(
        eq(organizations.id, roleAssignments.organizationId),
        eq(organizations.status, "active"),
      ))
      .where(and(
        eq(roleAssignments.userId, userId),
        isNull(roleAssignments.revokedAt),
        organizationId === undefined ? undefined : eq(roleAssignments.organizationId, organizationId),
      ));
    return rows.map(({ assignment }) => mapRoleRow(assignment));
  }

  // -------------------------------------------------------------------------
  // GET /v1/me/workspaces (supports BOTH cookie session & OAuth Bearer JWT)
  // Filters organizations, outlets, and services by active status & effective permissions
  // -------------------------------------------------------------------------
  app.get("/v1/me/workspaces", async (c) => {
    const authCtx = await requireAuthenticatedUser(c.req.raw);
    if (!authCtx) return c.json({ error: "UNAUTHORIZED" }, 401);

    const userId = authCtx.user.id;
    const userEmail = authCtx.user.email.toLowerCase();

    const [userAssignments, pendingInvites] = await Promise.all([
      getUserRoleAssignments(userId),
      db
        .select()
        .from(invitations)
        .where(
          and(
            eq(invitations.email, userEmail),
            isNull(invitations.acceptedAt),
            isNull(invitations.revokedAt),
          ),
        ),
    ]);

    const activeAssignments = userAssignments.filter(
      (a) => a.revokedAt === null,
    );
    const orgIds = Array.from(
      new Set(activeAssignments.map((a) => a.organizationId)),
    );

    let workspaces: WorkspaceEntry[] = [];
    if (orgIds.length > 0) {
      const [orgRows, outletRows, serviceRows] = await Promise.all([
        db
          .select()
          .from(organizations)
          .where(inArray(organizations.id, orgIds)),
        db
          .select()
          .from(outlets)
          .where(inArray(outlets.organizationId, orgIds)),
        db
          .select()
          .from(serviceInstances)
          .where(inArray(serviceInstances.organizationId, orgIds)),
      ]);

      workspaces = orgRows
        .filter((org) => org.status === "active")
        .map((org): WorkspaceEntry | null => {
          const orgRoles = activeAssignments.filter(
            (a) => a.organizationId === org.id,
          );
          const primaryRole = getPrimaryRoleForOrganization(orgRoles, org.id);
          if (!primaryRole) return null;

          const hasOrgWideOutletAccess = orgRoles.some(
            (r) => r.outletId === null,
          );
          const permittedOutletIds = new Set(
            orgRoles
              .map((r) => r.outletId)
              .filter((id): id is string => id !== null),
          );

          const hasAllServiceAccess = orgRoles.some(
            (r) => r.serviceInstanceId === null,
          );
          const permittedServiceIds = new Set(
            orgRoles
              .map((r) => r.serviceInstanceId)
              .filter((id): id is string => id !== null),
          );

          return {
            organization: {
              id: org.id,
              slug: org.slug,
              name: org.name,
              logoUrl: org.logoUrl ?? null,
              status: org.status as EntityStatus,
              createdAt: org.createdAt,
            },
            outlets: outletRows
              .filter(
                (o) =>
                  o.organizationId === org.id &&
                  o.status === "active" &&
                  (hasOrgWideOutletAccess || permittedOutletIds.has(o.id)),
              )
              .map((o) => ({
                id: o.id,
                organizationId: o.organizationId,
                slug: o.slug,
                name: o.name,
                timezone: o.timezone,
                status: o.status as EntityStatus,
              })),
            services: serviceRows
              .filter(
                (s) =>
                  s.organizationId === org.id &&
                  s.status === "active" &&
                  (hasAllServiceAccess || permittedServiceIds.has(s.id)),
              )
              .map((s) => ({
                id: s.id,
                organizationId: s.organizationId,
                serviceType: s.serviceType as ServiceType,
                label: s.label,
                baseUrl: s.baseUrl,
                status: s.status as EntityStatus,
                metadata: safeParseJson<Record<string, unknown>>(
                  s.metadataJson,
                  {},
                ),
              })),
            roles: orgRoles,
            primaryRole,
          };
        })
        .filter((w): w is WorkspaceEntry => w !== null);
    }

    const nowIso = new Date().toISOString();
    const validPendingInvites = pendingInvites.filter(
      (inv) => inv.expiresAt > nowIso,
    );

    const returnTo = c.req.query("returnTo") ?? null;
    const lastOrgId = c.req.query("lastOrgId");
    const lastWorkspace = lastOrgId
      ? {
          organizationId: lastOrgId,
          outletId: c.req.query("lastOutletId") ?? null,
          serviceInstanceId: c.req.query("lastServiceId") ?? null,
        }
      : null;

    const recommendedDestination = resolvePostLoginDestination({
      workspaces,
      pendingInvitationCount: validPendingInvites.length,
      returnTo,
      lastWorkspace,
    });

    const payload: WorkspaceContext = {
      user: authCtx.user,
      workspaces,
      pendingInvitationCount: validPendingInvites.length,
      recommendedDestination,
    };

    return c.json(payload);
  });

  // -------------------------------------------------------------------------
  // POST /v1/organizations
  // -------------------------------------------------------------------------
  app.post("/v1/organizations", v1JsonBodyLimit, async (c) => {
    const authCtx = await requireAuthenticatedUser(c.req.raw);
    if (!authCtx) return c.json({ error: "UNAUTHORIZED" }, 401);

    const parsed = CreateOrganizationInputSchema.safeParse(
      await c.req.json().catch(() => null),
    );
    if (!parsed.success) {
      return c.json(
        { error: "VALIDATION_ERROR", details: parsed.error.flatten() },
        400,
      );
    }

    const now = new Date().toISOString();
    const orgId = generateId("org");
    const roleId = generateId("role");

    const created = await db.transaction(async (tx) => {
      const [insertedOrg] = await tx.insert(organizations).values({
        id: orgId,
        slug: parsed.data.slug,
        name: parsed.data.name,
        logoUrl: parsed.data.logoUrl ?? null,
        status: "active",
        createdAt: now,
        updatedAt: now,
      }).onConflictDoNothing({ target: organizations.slug }).returning({ id: organizations.id });
      if (!insertedOrg) return false;

      await tx.insert(memberships).values({
        id: generateId("mem"),
        organizationId: orgId,
        userId: authCtx.user.id,
        status: "active",
        createdAt: now,
      });

      await tx.insert(roleAssignments).values({
        id: roleId,
        userId: authCtx.user.id,
        organizationId: orgId,
        outletId: null,
        serviceInstanceId: null,
        role: "owner",
        permissionsJson: "[]",
        createdAt: now,
        revokedAt: null,
      });
      return true;
    });

    if (!created) {
      return c.json({ error: "ORGANIZATION_SLUG_EXISTS" }, 409);
    }

    return c.json(
      {
        id: orgId,
        slug: parsed.data.slug,
        name: parsed.data.name,
        logoUrl: parsed.data.logoUrl ?? null,
        status: "active",
        createdAt: now,
        ownerRoleAssignmentId: roleId,
      },
      201,
    );
  });

  // -------------------------------------------------------------------------
  // POST /v1/organizations/:orgId/outlets
  // -------------------------------------------------------------------------
  app.post("/v1/organizations/:orgId/outlets", v1JsonBodyLimit, async (c) => {
    const authCtx = await requireAuthenticatedUser(c.req.raw);
    if (!authCtx) return c.json({ error: "UNAUTHORIZED" }, 401);

    const orgId = c.req.param("orgId");
    const assignments = await getUserRoleAssignments(authCtx.user.id, orgId);
    const access = evaluateRoleAccess({
      assignments,
      organizationId: orgId,
      requireOrgWide: true,
      allowedRoles: ["owner", "admin"],
    });
    if (!access.allowed) return c.json({ error: "FORBIDDEN" }, 403);

    const parsed = CreateOutletInputSchema.safeParse(
      await c.req.json().catch(() => null),
    );
    if (!parsed.success) {
      return c.json(
        { error: "VALIDATION_ERROR", details: parsed.error.flatten() },
        400,
      );
    }

    const now = new Date().toISOString();
    const outletId = generateId("out");
    const [insertedOutlet] = await db.insert(outlets).values({
      id: outletId,
      organizationId: orgId,
      slug: parsed.data.slug,
      name: parsed.data.name,
      timezone: parsed.data.timezone,
      status: "active",
      createdAt: now,
    }).onConflictDoNothing({ target: [outlets.organizationId, outlets.slug] }).returning({ id: outlets.id });
    if (!insertedOutlet) {
      return c.json({ error: "OUTLET_SLUG_EXISTS" }, 409);
    }

    return c.json(
      {
        id: outletId,
        organizationId: orgId,
        slug: parsed.data.slug,
        name: parsed.data.name,
        timezone: parsed.data.timezone,
        status: "active",
      },
      201,
    );
  });

  // -------------------------------------------------------------------------
  // POST /v1/organizations/:orgId/services (restricted to trusted origins!)
  // -------------------------------------------------------------------------
  app.post("/v1/organizations/:orgId/services", v1JsonBodyLimit, async (c) => {
    const authCtx = await requireAuthenticatedUser(c.req.raw);
    if (!authCtx) return c.json({ error: "UNAUTHORIZED" }, 401);

    const orgId = c.req.param("orgId");
    const assignments = await getUserRoleAssignments(authCtx.user.id, orgId);
    const access = evaluateRoleAccess({
      assignments,
      organizationId: orgId,
      requireOrgWide: true,
      allowedRoles: ["owner", "admin"],
    });
    if (!access.allowed) return c.json({ error: "FORBIDDEN" }, 403);

    const parsed = CreateServiceInstanceInputSchema.safeParse(
      await c.req.json().catch(() => null),
    );
    if (!parsed.success) {
      return c.json(
        { error: "VALIDATION_ERROR", details: parsed.error.flatten() },
        400,
      );
    }

    const hostname = serviceHostname(parsed.data.baseUrl);
    if (!hostname || !isTrustedServiceUrl(parsed.data.baseUrl, options.trustedServiceOrigins)) {
      return c.json(
        {
          error: "UNTRUSTED_SERVICE_ORIGIN",
          message:
            "URL layanan harus berasal dari domain Tampiloka yang diizinkan.",
        },
        400,
      );
    }

    const now = new Date().toISOString();
    const serviceId = generateId("svc");
    let registered = false;
    try {
      registered = await db.transaction(async (tx) => {
        if (await serviceHostnameIsClaimed(tx, hostname, serviceId)) return false;
        await tx.insert(serviceInstances).values({
          id: serviceId,
          organizationId: orgId,
          serviceType: parsed.data.serviceType,
          label: parsed.data.label,
          baseUrl: parsed.data.baseUrl,
          status: "active",
          metadataJson: JSON.stringify(parsed.data.metadata ?? {}),
          createdAt: now,
        });
        await claimServiceDomain(tx, hostname, serviceId, now);
        return true;
      });
    } catch (error) {
      if (error instanceof ServiceHostnameConflictError) {
        return c.json({ error: "SERVICE_HOSTNAME_IN_USE" }, 409);
      }
      throw error;
    }
    if (!registered) return c.json({ error: "SERVICE_HOSTNAME_IN_USE" }, 409);

    return c.json(
      {
        id: serviceId,
        organizationId: orgId,
        serviceType: parsed.data.serviceType,
        label: parsed.data.label,
        baseUrl: parsed.data.baseUrl,
        status: "active",
        metadata: parsed.data.metadata ?? {},
      },
      201,
    );
  });

  const clientLandingRoute = "/v1/organizations/:orgId/client-landings/:projectId";
  app.put(clientLandingRoute, bodyLimit({ maxSize: 32_768 }));
  app.on(["GET", "PUT"], clientLandingRoute, async (c) => {
    c.header("Cache-Control", "no-store");
    if (!options.portal || !options.clientLandingDomainSuffixes?.length ||
        !options.clientLandingProvisioningKey || options.clientLandingProvisioningKey.length < 32) {
      return c.json({ error: "CLIENT_LANDING_PROVISIONING_DISABLED" }, 503);
    }
    if (!/^Bearer\s+\S+$/i.test(c.req.header("authorization") ?? "") ||
        !await matchesProvisioningKey(
          options.clientLandingProvisioningKey, c.req.header("x-tampiloka-landing-key") ?? "",
        )) {
      return c.json({ error: "UNAUTHORIZED" }, 401);
    }
    const actor = await requireAuthenticatedUser(c.req.raw);
    if (!actor) return c.json({ error: "UNAUTHORIZED" }, 401);
    if (!actor.user.emailVerified) return c.json({ error: "FORBIDDEN" }, 403);

    const projectId = ClientLandingProjectId.safeParse(c.req.param("projectId"));
    const input = c.req.method === "PUT"
      ? ClientLandingInput.safeParse(await c.req.json().catch(() => null))
      : undefined;
    if (!projectId.success || input?.success === false) {
      return c.json({ error: "VALIDATION_ERROR" }, 400);
    }
    const origin = input?.data.origin ?? c.req.query("origin") ?? "";
    const serviceType = ClientLandingServiceType.safeParse(input?.data.serviceType ?? c.req.query("serviceType") ?? "landing");
    const primaryOutletSlug = ClientLandingOutletSlug.optional().safeParse(input?.data.primaryOutletSlug ?? c.req.query("primaryOutletSlug"));
    if (!serviceType.success || !primaryOutletSlug.success || (serviceType.data === "cafe" && !primaryOutletSlug.data)) {
      return c.json({ error: "VALIDATION_ERROR" }, 400);
    }
    if (!isClientLandingOrigin(origin, options.clientLandingDomainSuffixes)) {
      return c.json({ error: "UNTRUSTED_CLIENT_LANDING_ORIGIN" }, 400);
    }

    try {
      return c.json(await registerClientLanding({
        db,
        actorId: actor.user.id,
        orgId: c.req.param("orgId"),
        projectId: projectId.data,
        origin,
        serviceType: serviceType.data,
        primaryOutletSlug: primaryOutletSlug.data,
        input: input?.data,
      }));
    } catch (error) {
      if (error instanceof LandingRegistrationError) {
        return c.json({ error: error.message }, error.status);
      }
      return c.json({ error: "CLIENT_LANDING_STATE_UNAVAILABLE" }, 503);
    }
  });

  // -------------------------------------------------------------------------
  // POST /v1/organizations/:orgId/invitations
  // -------------------------------------------------------------------------
  app.post("/v1/organizations/:orgId/invitations", v1JsonBodyLimit, async (c) => {
    const authCtx = await requireAuthenticatedUser(c.req.raw);
    if (!authCtx) return c.json({ error: "UNAUTHORIZED" }, 401);

    const parsed = CreateInvitationInputSchema.safeParse(
      await c.req.json().catch(() => null),
    );
    if (!parsed.success) {
      return c.json(
        { error: "VALIDATION_ERROR", details: parsed.error.flatten() },
        400,
      );
    }

    const orgId = c.req.param("orgId");
    const assignments = await getUserRoleAssignments(authCtx.user.id, orgId);
    const grant = evaluateRoleGrantPermission({
      actorAssignments: assignments,
      organizationId: orgId,
      targetRole: parsed.data.role,
      targetOutletId: parsed.data.outletId ?? null,
      targetServiceInstanceId: parsed.data.serviceInstanceId ?? null,
    });
    if (!grant.allowed) {
      return c.json({ error: "FORBIDDEN", reason: grant.reason }, 403);
    }

    if (!await isActiveWorkspaceScope(db, orgId, parsed.data)) {
      return c.json({ error: "INVALID_WORKSPACE_SCOPE" }, 400);
    }
    const { serviceInstanceId: _serviceInstanceId, ...invitation } =
      await issueWorkspaceInvitation(db, orgId, authCtx.user.id, parsed.data);
    return c.json(invitation, 201);
  });

  // -------------------------------------------------------------------------
  // POST /v1/invitations/:token/accept (requires verified email + atomic tx)
  // -------------------------------------------------------------------------
  app.post("/v1/invitations/:token/accept", async (c) => {
    const authCtx = await requireAuthenticatedUser(c.req.raw);
    if (!authCtx) return c.json({ error: "UNAUTHORIZED" }, 401);

    if (requireVerifiedEmailForInvites && !authCtx.user.emailVerified) {
      return c.json(
        {
          error: "EMAIL_NOT_VERIFIED",
          message: "Verifikasi email diperlukan sebelum menerima undangan.",
        },
        403,
      );
    }

    const token = c.req.param("token");
    const now = new Date().toISOString();

    const outcome = await db.transaction(async (tx) => {
      const [inv] = await tx
        .select()
        .from(invitations)
        .where(eq(invitations.token, token));

      if (!inv || inv.revokedAt || inv.acceptedAt) {
        return { error: "INVITATION_INVALID" as const, status: 404 as const };
      }

      if (inv.expiresAt <= now) {
        return { error: "INVITATION_EXPIRED" as const, status: 410 as const };
      }

      if (inv.email.toLowerCase() !== authCtx.user.email.toLowerCase()) {
        return {
          error: "INVITATION_EMAIL_MISMATCH" as const,
          status: 403 as const,
        };
      }

      if (!await isActiveWorkspaceScope(tx, inv.organizationId, inv)) {
        return { error: "INVITATION_INVALID" as const, status: 404 as const };
      }

      const [member] = await tx.select({ status: memberships.status }).from(memberships).where(and(
        eq(memberships.organizationId, inv.organizationId), eq(memberships.userId, authCtx.user.id),
      ));
      if (member && member.status !== "active") {
        return { error: "MEMBERSHIP_INACTIVE" as const, status: 403 as const };
      }

      const [claimed] = await tx
        .update(invitations)
        .set({ acceptedAt: now })
        .where(
          and(
            eq(invitations.id, inv.id),
            isNull(invitations.acceptedAt),
            isNull(invitations.revokedAt),
          ),
        )
        .returning({ id: invitations.id });
      if (!claimed) {
        return { error: "INVITATION_INVALID" as const, status: 404 as const };
      }

      await tx
        .insert(memberships)
        .values({
          id: generateId("mem"),
          organizationId: inv.organizationId,
          userId: authCtx.user.id,
          status: "active",
          createdAt: now,
        })
        .onConflictDoNothing();

      const roleId = generateId("role");
      await tx.insert(roleAssignments).values({
        id: roleId,
        userId: authCtx.user.id,
        organizationId: inv.organizationId,
        outletId: inv.outletId ?? null,
        serviceInstanceId: inv.serviceInstanceId ?? null,
        role: inv.role,
        permissionsJson: "[]",
        createdAt: now,
        revokedAt: null,
      });

      return {
        ok: true as const,
        organizationId: inv.organizationId,
        outletId: inv.outletId ?? null,
        roleAssignmentId: roleId,
        role: inv.role,
      };
    });

    if ("error" in outcome) {
      return c.json({ error: outcome.error }, outcome.status);
    }

    return c.json({
      accepted: true,
      organizationId: outcome.organizationId,
      outletId: outcome.outletId,
      roleAssignmentId: outcome.roleAssignmentId,
      role: outcome.role,
    });
  });

  // -------------------------------------------------------------------------
  // POST /v1/organizations/:orgId/role-assignments
  // -------------------------------------------------------------------------
  app.post("/v1/organizations/:orgId/role-assignments", v1JsonBodyLimit, async (c) => {
    const authCtx = await requireAuthenticatedUser(c.req.raw);
    if (!authCtx) return c.json({ error: "UNAUTHORIZED" }, 401);

    const parsed = CreateRoleAssignmentInputSchema.safeParse(
      await c.req.json().catch(() => null),
    );
    if (!parsed.success) {
      return c.json(
        { error: "VALIDATION_ERROR", details: parsed.error.flatten() },
        400,
      );
    }

    const orgId = c.req.param("orgId");
    const callerAssignments = await getUserRoleAssignments(
      authCtx.user.id,
      orgId,
    );
    const grant = evaluateRoleGrantPermission({
      actorAssignments: callerAssignments,
      organizationId: orgId,
      targetRole: parsed.data.role,
      targetOutletId: parsed.data.outletId ?? null,
      targetServiceInstanceId: parsed.data.serviceInstanceId ?? null,
    });
    if (!grant.allowed) {
      return c.json({ error: "FORBIDDEN", reason: grant.reason }, 403);
    }

    if (!await isActiveWorkspaceScope(db, orgId, parsed.data)) {
      return c.json({ error: "INVALID_WORKSPACE_SCOPE" }, 400);
    }

    const now = new Date().toISOString();
    const roleId = generateId("role");
    const targetOutletId = parsed.data.outletId ?? null;
    const targetServiceInstanceId = parsed.data.serviceInstanceId ?? null;

    const outcome = await db.transaction(async (tx) => {
      const [targetUser] = await tx
        .select({ id: userTable.id })
        .from(userTable)
        .where(eq(userTable.id, parsed.data.userId));
      if (!targetUser) {
        return { error: "USER_NOT_FOUND" as const, status: 404 as const };
      }

      const [existingMember] = await tx
        .select({ status: memberships.status })
        .from(memberships)
        .where(
          and(
            eq(memberships.organizationId, orgId),
            eq(memberships.userId, parsed.data.userId),
          ),
        );
      if (existingMember && existingMember.status !== "active") {
        return { error: "MEMBERSHIP_INACTIVE" as const, status: 409 as const };
      }

      if (!existingMember) {
        await tx
          .insert(memberships)
          .values({
            id: generateId("mem"),
            organizationId: orgId,
            userId: parsed.data.userId,
            status: "active",
            createdAt: now,
          })
          .onConflictDoNothing();
      }

      const [existingRole] = await tx
        .select({ id: roleAssignments.id })
        .from(roleAssignments)
        .where(
          and(
            eq(roleAssignments.organizationId, orgId),
            eq(roleAssignments.userId, parsed.data.userId),
            eq(roleAssignments.role, parsed.data.role),
            targetOutletId ? eq(roleAssignments.outletId, targetOutletId) : isNull(roleAssignments.outletId),
            targetServiceInstanceId
              ? eq(roleAssignments.serviceInstanceId, targetServiceInstanceId)
              : isNull(roleAssignments.serviceInstanceId),
            isNull(roleAssignments.revokedAt),
          ),
        )
        .limit(1);
      if (existingRole) {
        return { id: existingRole.id, role: parsed.data.role, status: 200 as const };
      }

      await tx.insert(roleAssignments).values({
        id: roleId,
        userId: parsed.data.userId,
        organizationId: orgId,
        outletId: targetOutletId,
        serviceInstanceId: targetServiceInstanceId,
        role: parsed.data.role,
        permissionsJson: JSON.stringify(parsed.data.permissions ?? []),
        createdAt: now,
        revokedAt: null,
      });

      return { id: roleId, role: parsed.data.role, status: 201 as const };
    });

    if ("error" in outcome) {
      return c.json({ error: outcome.error }, outcome.status);
    }

    return c.json({ id: outcome.id, role: outcome.role }, outcome.status);
  });

  // -------------------------------------------------------------------------
  // DELETE /v1/role-assignments/:id (instant access revocation)
  // -------------------------------------------------------------------------
  app.delete("/v1/role-assignments/:id", async (c) => {
    const authCtx = await requireAuthenticatedUser(c.req.raw);
    if (!authCtx) return c.json({ error: "UNAUTHORIZED" }, 401);

    const result = await revokeWorkspaceRole(db, {
      assignmentId: c.req.param("id"),
      authorize: async (tx, target) => {
        const assignments = await getUserRoleAssignments(authCtx.user.id, target.organizationId, tx);
        const access = evaluateRoleAccess({
          assignments,
          organizationId: target.organizationId,
          outletId: target.outletId,
          serviceInstanceId: target.serviceInstanceId,
          requireOrgWide: !target.outletId && !target.serviceInstanceId,
          allowedRoles: ["owner", "admin"],
        });
        return !!access.matchedAssignment &&
          canRevokeRole(access.matchedAssignment.role, target.role as TampilokaRole);
      },
    });
    if ("error" in result) return c.json({ error: result.error }, result.status);
    return c.json({ revoked: true, ...result });
  });

  app.post("/v1/organizations/:orgId/feedback", bodyLimit({ maxSize: 370_000 }), async (c) => {
    const authCtx = await requireAuthenticatedUser(c.req.raw);
    if (!authCtx) return c.json({ error: "UNAUTHORIZED" }, 401);
    if (!/^Bearer\s+/i.test(c.req.header("authorization") ?? "") &&
        !isTrustedWriteOrigin(c.req.raw, options.trustedOrigins ?? [])) {
      return c.json({ error: "ORIGIN_FORBIDDEN" }, 403);
    }
    const input = WorkspaceFeedbackInputSchema.safeParse(await readInput(c.req.raw));
    if (!input.success) return c.json({ error: "VALIDATION_ERROR" }, 400);
    const orgId = c.req.param("orgId");
    const [membership] = await db.select({ id: memberships.id }).from(memberships)
      .innerJoin(organizations, eq(organizations.id, memberships.organizationId))
      .innerJoin(roleAssignments, and(
        eq(roleAssignments.organizationId, memberships.organizationId),
        eq(roleAssignments.userId, memberships.userId),
      ))
      .where(and(
        eq(memberships.organizationId, orgId), eq(memberships.userId, authCtx.user.id),
        eq(memberships.status, "active"), eq(organizations.status, "active"), isNull(roleAssignments.revokedAt),
      )).limit(1);
    if (!membership) return c.json({ error: "FORBIDDEN" }, 403);
    const id = generateId("feedback");
    const { screenshot, device, appVersion, source, message } = input.data;
    const now = new Date();
    await db.transaction(async (tx) => {
      await tx.insert(workspaceFeedback).values({
        id, organizationId: orgId, submittedByUserId: authCtx.user.id, source, message,
        appVersion, deviceJson: device ? JSON.stringify(device) : null, createdAt: now.toISOString(),
      });
      if (screenshot) {
        await tx.insert(workspaceFeedbackScreenshots).values({
          ...screenshot,
          feedbackId: id,
          expiresAt: new Date(now.getTime() + 30 * 24 * 3_600_000).toISOString(),
        });
      }
    });
    return c.json({ id }, 201);
  });

  app.route("/v1/admin", createInternalAdmin({
    db,
    authenticate: (request) => {
      if (!request.headers.has("authorization")) {
        return requireAuthenticatedUser(request);
      }
      // Bearer access tokens (e.g. issued to the first-party `tampiloka-web`
      // PKCE client for tampiloka.site) may call only the read-only operator
      // identity endpoint. Every other internal-admin route remains
      // cookie-session-only, exactly as before.
      let pathname: string;
      try {
        pathname = new URL(request.url).pathname;
      } catch {
        return Promise.resolve(null);
      }
      return request.method === "GET" && pathname === "/v1/admin/me"
        ? requireAuthenticatedUser(request)
        : Promise.resolve(null);
    },
    trustedOrigins: options.trustedOrigins ?? [],
    trustServiceUrl: (url) => isTrustedServiceUrl(url, options.trustedServiceOrigins),
  }));

  // -------------------------------------------------------------------------
  // POST /v1/access/introspect (service-to-service access & revocation check)
  // -------------------------------------------------------------------------
  app.post("/v1/access/introspect", v1JsonBodyLimit, async (c) => {
    if (!options.introspectionApiKey || options.introspectionApiKey.length < 32) {
      return c.json({ error: "INTROSPECTION_NOT_CONFIGURED" }, 503);
    }
    const provided = c.req.header("x-tampiloka-introspect-key") ?? "";
    if (!await matchesProvisioningKey(options.introspectionApiKey, provided)) {
      return c.json({ error: "UNAUTHORIZED" }, 401);
    }

    const parsed = AccessIntrospectRequestSchema.safeParse(
      await c.req.json().catch(() => null),
    );
    if (!parsed.success) {
      return c.json(
        { error: "VALIDATION_ERROR", details: parsed.error.flatten() },
        400,
      );
    }

    const { organizationId, userId, outletId, serviceInstanceId } = parsed.data;

    // Fetch organization, membership, optional outlet/service, and active role
    // assignments in a single parallel batch instead of sequential round-trips.
    const [orgRows, memRows, outletRows, svcRows, roleRows] = await Promise.all([
      db
        .select({ status: organizations.status })
        .from(organizations)
        .where(eq(organizations.id, organizationId)),
      db
        .select({ status: memberships.status })
        .from(memberships)
        .where(
          and(
            eq(memberships.organizationId, organizationId),
            eq(memberships.userId, userId),
          ),
        ),
      outletId
        ? db
            .select({ status: outlets.status })
            .from(outlets)
            .where(
              and(
                eq(outlets.id, outletId),
                eq(outlets.organizationId, organizationId),
              ),
            )
        : Promise.resolve([]),
      serviceInstanceId
        ? db
            .select({ status: serviceInstances.status })
            .from(serviceInstances)
            .where(
              and(
                eq(serviceInstances.id, serviceInstanceId),
                eq(serviceInstances.organizationId, organizationId),
              ),
            )
        : Promise.resolve([]),
      db
        .select()
        .from(roleAssignments)
        .where(
          and(
            eq(roleAssignments.userId, userId),
            eq(roleAssignments.organizationId, organizationId),
            isNull(roleAssignments.revokedAt),
          ),
        ),
    ]);

    const [orgRow] = orgRows;
    if (!orgRow || orgRow.status !== "active") {
      return c.json({
        active: false,
        role: null,
        permissions: [],
        reason: "organization_inactive",
      });
    }

    const [memRow] = memRows;
    if (!memRow || memRow.status !== "active") {
      return c.json({
        active: false,
        role: null,
        permissions: [],
        reason: "membership_inactive",
      });
    }

    if (outletId) {
      const [outletRow] = outletRows;
      if (!outletRow || outletRow.status !== "active") {
        return c.json({
          active: false,
          role: null,
          permissions: [],
          reason: "outlet_inactive",
        });
      }
    }

    if (serviceInstanceId) {
      const [svcRow] = svcRows;
      if (!svcRow || svcRow.status !== "active") {
        return c.json({
          active: false,
          role: null,
          permissions: [],
          reason: "service_inactive",
        });
      }
    }

    const assignments = roleRows.map(mapRoleRow);
    const result = evaluateRoleAccess({
      assignments,
      organizationId,
      outletId: outletId ?? undefined,
      serviceInstanceId: serviceInstanceId ?? undefined,
      allowedRoles: parsed.data.allowedRoles,
      requiredPermission: parsed.data.requiredPermission,
    });

    return c.json({
      active: result.allowed,
      role: result.matchedAssignment?.role ?? null,
      permissions: result.matchedAssignment?.permissions ?? [],
      reason: result.reason,
      ...(result.allowed
        ? await getWorkspaceFeatures(db, organizationId, outletId)
        : {}),
    });
  });

  return app;
}
