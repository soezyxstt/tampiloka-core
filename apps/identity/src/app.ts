import { Hono } from "hono";
import { cors } from "hono/cors";
import { and, eq, inArray, isNull } from "drizzle-orm";
import {
  AccessIntrospectRequestSchema,
  CreateInvitationInputSchema,
  CreateOrganizationInputSchema,
  CreateOutletInputSchema,
  CreateRoleAssignmentInputSchema,
  CreateServiceInstanceInputSchema,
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
import type { IdentityAuth } from "./auth.js";
import type { IdentityDb } from "./db/index.js";
import {
  invitations,
  memberships,
  organizations,
  outlets,
  roleAssignments,
  serviceInstances,
} from "./db/schema.js";

export interface CreateIdentityAppOptions {
  db: IdentityDb;
  auth: IdentityAuth;
  trustedOrigins?: string[];
  introspectionApiKey?: string;
}

function generateId(prefix: string): string {
  return `${prefix}_${crypto.randomUUID().replace(/-/g, "")}`;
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

export function createIdentityApp(options: CreateIdentityAppOptions) {
  const { db, auth } = options;
  const app = new Hono();

  app.use(
    "*",
    cors({
      origin: (origin) => {
        if (!origin) return origin;
        if (!options.trustedOrigins || options.trustedOrigins.length === 0) {
          return origin;
        }
        return options.trustedOrigins.includes(origin) ? origin : "";
      },
      credentials: true,
      allowHeaders: [
        "Content-Type",
        "Authorization",
        "x-tampiloka-introspect-key",
      ],
      allowMethods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    }),
  );

  app.get("/health", (c) =>
    c.json({ ok: true, service: "tampiloka-identity" }),
  );

  // Standard OIDC JWKS discovery alias
  app.get("/.well-known/jwks.json", async (c) => {
    const url = new URL(c.req.url);
    url.pathname = "/api/auth/jwks";
    const req = new Request(url.toString(), {
      method: "GET",
      headers: c.req.raw.headers,
    });
    return auth.handler(req);
  });

  // Better Auth endpoints (sign-in, sign-up, session, OAuth 2.1, JWKS)
  app.all("/api/auth/*", (c) => auth.handler(c.req.raw));

  async function requireSession(headers: Headers) {
    const session = await auth.api.getSession({ headers });
    if (!session?.user) return null;
    return session;
  }

  async function getUserRoleAssignments(
    userId: string,
    organizationId?: string,
  ): Promise<RoleAssignment[]> {
    const rows = organizationId
      ? await db
          .select()
          .from(roleAssignments)
          .where(
            and(
              eq(roleAssignments.userId, userId),
              eq(roleAssignments.organizationId, organizationId),
            ),
          )
      : await db
          .select()
          .from(roleAssignments)
          .where(eq(roleAssignments.userId, userId));
    return rows.map(mapRoleRow);
  }

  // -------------------------------------------------------------------------
  // GET /v1/me/workspaces
  // -------------------------------------------------------------------------
  app.get("/v1/me/workspaces", async (c) => {
    const session = await requireSession(c.req.raw.headers);
    if (!session) return c.json({ error: "UNAUTHORIZED" }, 401);

    const userId = session.user.id;
    const userEmail = session.user.email.toLowerCase();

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
        .map((org): WorkspaceEntry | null => {
          const orgRoles = activeAssignments.filter(
            (a) => a.organizationId === org.id,
          );
          const primaryRole = getPrimaryRoleForOrganization(orgRoles, org.id);
          if (!primaryRole) return null;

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
              .filter((o) => o.organizationId === org.id)
              .map((o) => ({
                id: o.id,
                organizationId: o.organizationId,
                slug: o.slug,
                name: o.name,
                timezone: o.timezone,
                status: o.status as EntityStatus,
              })),
            services: serviceRows
              .filter((s) => s.organizationId === org.id)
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
          } satisfies WorkspaceEntry;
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
      user: {
        id: session.user.id,
        email: session.user.email,
        name: session.user.name,
        image: session.user.image ?? null,
        emailVerified: Boolean(session.user.emailVerified),
      },
      workspaces,
      pendingInvitationCount: validPendingInvites.length,
      recommendedDestination,
    };

    return c.json(payload);
  });

  // -------------------------------------------------------------------------
  // POST /v1/organizations
  // -------------------------------------------------------------------------
  app.post("/v1/organizations", async (c) => {
    const session = await requireSession(c.req.raw.headers);
    if (!session) return c.json({ error: "UNAUTHORIZED" }, 401);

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

    await db.insert(organizations).values({
      id: orgId,
      slug: parsed.data.slug,
      name: parsed.data.name,
      logoUrl: parsed.data.logoUrl ?? null,
      status: "active",
      createdAt: now,
      updatedAt: now,
    });

    await db.insert(memberships).values({
      id: generateId("mem"),
      organizationId: orgId,
      userId: session.user.id,
      status: "active",
      createdAt: now,
    });

    const roleId = generateId("role");
    await db.insert(roleAssignments).values({
      id: roleId,
      userId: session.user.id,
      organizationId: orgId,
      outletId: null,
      serviceInstanceId: null,
      role: "owner",
      permissionsJson: "[]",
      createdAt: now,
      revokedAt: null,
    });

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
  app.post("/v1/organizations/:orgId/outlets", async (c) => {
    const session = await requireSession(c.req.raw.headers);
    if (!session) return c.json({ error: "UNAUTHORIZED" }, 401);

    const orgId = c.req.param("orgId");
    const assignments = await getUserRoleAssignments(session.user.id, orgId);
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
    await db.insert(outlets).values({
      id: outletId,
      organizationId: orgId,
      slug: parsed.data.slug,
      name: parsed.data.name,
      timezone: parsed.data.timezone,
      status: "active",
      createdAt: now,
    });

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
  // POST /v1/organizations/:orgId/services
  // -------------------------------------------------------------------------
  app.post("/v1/organizations/:orgId/services", async (c) => {
    const session = await requireSession(c.req.raw.headers);
    if (!session) return c.json({ error: "UNAUTHORIZED" }, 401);

    const orgId = c.req.param("orgId");
    const assignments = await getUserRoleAssignments(session.user.id, orgId);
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

    const now = new Date().toISOString();
    const serviceId = generateId("svc");
    await db.insert(serviceInstances).values({
      id: serviceId,
      organizationId: orgId,
      serviceType: parsed.data.serviceType,
      label: parsed.data.label,
      baseUrl: parsed.data.baseUrl,
      status: "active",
      metadataJson: JSON.stringify(parsed.data.metadata ?? {}),
      createdAt: now,
    });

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

  // -------------------------------------------------------------------------
  // POST /v1/organizations/:orgId/invitations
  // -------------------------------------------------------------------------
  app.post("/v1/organizations/:orgId/invitations", async (c) => {
    const session = await requireSession(c.req.raw.headers);
    if (!session) return c.json({ error: "UNAUTHORIZED" }, 401);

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
    const assignments = await getUserRoleAssignments(session.user.id, orgId);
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

    const now = new Date();
    const expiresAt = new Date(
      now.getTime() + parsed.data.expiresInHours * 3600 * 1000,
    ).toISOString();
    const id = generateId("inv");
    const token = generateId("tok");

    await db.insert(invitations).values({
      id,
      organizationId: orgId,
      email: parsed.data.email.toLowerCase(),
      outletId: parsed.data.outletId ?? null,
      serviceInstanceId: parsed.data.serviceInstanceId ?? null,
      role: parsed.data.role,
      token,
      invitedByUserId: session.user.id,
      expiresAt,
      acceptedAt: null,
      revokedAt: null,
      createdAt: now.toISOString(),
    });

    return c.json(
      {
        id,
        token,
        organizationId: orgId,
        email: parsed.data.email.toLowerCase(),
        outletId: parsed.data.outletId ?? null,
        role: parsed.data.role,
        expiresAt,
      },
      201,
    );
  });

  // -------------------------------------------------------------------------
  // POST /v1/invitations/:token/accept
  // -------------------------------------------------------------------------
  app.post("/v1/invitations/:token/accept", async (c) => {
    const session = await requireSession(c.req.raw.headers);
    if (!session) return c.json({ error: "UNAUTHORIZED" }, 401);

    const token = c.req.param("token");
    const [inv] = await db
      .select()
      .from(invitations)
      .where(eq(invitations.token, token));

    if (!inv || inv.revokedAt || inv.acceptedAt) {
      return c.json({ error: "INVITATION_INVALID" }, 404);
    }

    if (inv.expiresAt <= new Date().toISOString()) {
      return c.json({ error: "INVITATION_EXPIRED" }, 410);
    }

    if (inv.email.toLowerCase() !== session.user.email.toLowerCase()) {
      return c.json({ error: "INVITATION_EMAIL_MISMATCH" }, 403);
    }

    const now = new Date().toISOString();

    await db
      .insert(memberships)
      .values({
        id: generateId("mem"),
        organizationId: inv.organizationId,
        userId: session.user.id,
        status: "active",
        createdAt: now,
      })
      .onConflictDoNothing();

    const roleId = generateId("role");
    await db.insert(roleAssignments).values({
      id: roleId,
      userId: session.user.id,
      organizationId: inv.organizationId,
      outletId: inv.outletId ?? null,
      serviceInstanceId: inv.serviceInstanceId ?? null,
      role: inv.role,
      permissionsJson: "[]",
      createdAt: now,
      revokedAt: null,
    });

    await db
      .update(invitations)
      .set({ acceptedAt: now })
      .where(eq(invitations.id, inv.id));

    return c.json({
      accepted: true,
      organizationId: inv.organizationId,
      outletId: inv.outletId ?? null,
      roleAssignmentId: roleId,
      role: inv.role,
    });
  });

  // -------------------------------------------------------------------------
  // POST /v1/organizations/:orgId/role-assignments
  // -------------------------------------------------------------------------
  app.post("/v1/organizations/:orgId/role-assignments", async (c) => {
    const session = await requireSession(c.req.raw.headers);
    if (!session) return c.json({ error: "UNAUTHORIZED" }, 401);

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
      session.user.id,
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

    const now = new Date().toISOString();
    const roleId = generateId("role");

    await db
      .insert(memberships)
      .values({
        id: generateId("mem"),
        organizationId: orgId,
        userId: parsed.data.userId,
        status: "active",
        createdAt: now,
      })
      .onConflictDoNothing();

    await db.insert(roleAssignments).values({
      id: roleId,
      userId: parsed.data.userId,
      organizationId: orgId,
      outletId: parsed.data.outletId ?? null,
      serviceInstanceId: parsed.data.serviceInstanceId ?? null,
      role: parsed.data.role,
      permissionsJson: JSON.stringify(parsed.data.permissions ?? []),
      createdAt: now,
      revokedAt: null,
    });

    return c.json({ id: roleId, role: parsed.data.role }, 201);
  });

  // -------------------------------------------------------------------------
  // DELETE /v1/role-assignments/:id (instant access revocation)
  // -------------------------------------------------------------------------
  app.delete("/v1/role-assignments/:id", async (c) => {
    const session = await requireSession(c.req.raw.headers);
    if (!session) return c.json({ error: "UNAUTHORIZED" }, 401);

    const roleId = c.req.param("id");
    const [target] = await db
      .select()
      .from(roleAssignments)
      .where(eq(roleAssignments.id, roleId));

    if (!target) return c.json({ error: "NOT_FOUND" }, 404);

    const callerAssignments = await getUserRoleAssignments(
      session.user.id,
      target.organizationId,
    );
    const access = evaluateRoleAccess({
      assignments: callerAssignments,
      organizationId: target.organizationId,
      outletId: target.outletId ?? null,
      serviceInstanceId: target.serviceInstanceId ?? null,
      requireOrgWide: !target.outletId && !target.serviceInstanceId,
      allowedRoles: ["owner", "admin"],
    });
    if (
      !access.allowed ||
      !access.matchedAssignment ||
      !canRevokeRole(access.matchedAssignment.role, target.role as TampilokaRole)
    ) {
      return c.json({ error: "FORBIDDEN" }, 403);
    }

    const revokedAt = new Date().toISOString();
    await db
      .update(roleAssignments)
      .set({ revokedAt })
      .where(eq(roleAssignments.id, roleId));

    return c.json({ revoked: true, id: roleId, revokedAt });
  });

  // -------------------------------------------------------------------------
  // POST /v1/access/introspect (service-to-service access & revocation check)
  // -------------------------------------------------------------------------
  app.post("/v1/access/introspect", async (c) => {
    // Fail-closed: introspection key is always required unless explicitly omitted in non-prod tests
    if (!options.introspectionApiKey) {
      return c.json({ error: "INTROSPECTION_NOT_CONFIGURED" }, 503);
    }
    const provided = c.req.header("x-tampiloka-introspect-key");
    if (provided !== options.introspectionApiKey) {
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

    const assignments = await getUserRoleAssignments(
      parsed.data.userId,
      parsed.data.organizationId,
    );
    const result = evaluateRoleAccess({
      assignments,
      organizationId: parsed.data.organizationId,
      outletId: parsed.data.outletId ?? undefined,
      serviceInstanceId: parsed.data.serviceInstanceId ?? undefined,
      allowedRoles: parsed.data.allowedRoles,
      requiredPermission: parsed.data.requiredPermission,
    });

    return c.json({
      active: result.allowed,
      role: result.matchedAssignment?.role ?? null,
      permissions: result.matchedAssignment?.permissions ?? [],
      reason: result.reason,
    });
  });

  return app;
}
