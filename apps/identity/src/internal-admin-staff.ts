import { and, asc, eq, gt, isNull, ne } from "drizzle-orm";
import { CreateInvitationInputSchema, CreateRoleAssignmentInputSchema } from "@tampiloka/contracts";
import type { IdentityDb } from "./db/index.js";
import { invitations, memberships, roleAssignments, user } from "./db/schema.js";
import type { AdminGuard, AdminRoutes } from "./internal-admin.js";
import { readInput } from "./request.js";
import { findOrganization, generateIdentityId, isActiveWorkspaceScope } from "./workspace-directory.js";
import { issueWorkspaceInvitation } from "./workspace-invitations.js";

export function registerAdminStaff(app: AdminRoutes, db: IdentityDb, requireGrant: AdminGuard) {
  const staff = requireGrant("staff");

  app.get("/organizations/:orgId/staff", staff, async (c) => {
    const orgId = c.req.param("orgId");
    if (!await findOrganization(db, orgId)) return c.json({ error: "NOT_FOUND" }, 404);
    const [members, assignments, pendingInvitations] = await Promise.all([
      db.select({ id: user.id, name: user.name, email: user.email, status: memberships.status })
        .from(memberships).innerJoin(user, eq(user.id, memberships.userId))
        .where(eq(memberships.organizationId, orgId)).orderBy(asc(user.name), asc(user.id)),
      db.select({
        id: roleAssignments.id, userId: roleAssignments.userId, role: roleAssignments.role,
        outletId: roleAssignments.outletId, serviceInstanceId: roleAssignments.serviceInstanceId,
      }).from(roleAssignments).where(and(eq(roleAssignments.organizationId, orgId), isNull(roleAssignments.revokedAt))),
      db.select({
        id: invitations.id, email: invitations.email, role: invitations.role, outletId: invitations.outletId,
        serviceInstanceId: invitations.serviceInstanceId, expiresAt: invitations.expiresAt,
      }).from(invitations).where(and(
        eq(invitations.organizationId, orgId), isNull(invitations.acceptedAt), isNull(invitations.revokedAt),
        gt(invitations.expiresAt, new Date().toISOString()),
      )).orderBy(asc(invitations.expiresAt)),
    ]);
    return c.json({ members, assignments, invitations: pendingInvitations });
  });

  app.post("/organizations/:orgId/invitations", staff, async (c) => {
    const orgId = c.req.param("orgId");
    const input = CreateInvitationInputSchema.safeParse(await readInput(c.req.raw));
    if (!input.success) return c.json({ error: "VALIDATION_ERROR" }, 400);
    if (!await isActiveWorkspaceScope(db, orgId, input.data)) {
      return c.json({ error: "INVALID_WORKSPACE_SCOPE" }, 400);
    }
    const invitation = await issueWorkspaceInvitation(db, orgId, c.get("actorId"), input.data);
    return c.json({ invitation }, 201);
  });

  app.delete("/organizations/:orgId/invitations/:invitationId", staff, async (c) => {
    const [row] = await db.update(invitations).set({ revokedAt: new Date().toISOString() })
      .where(and(
        eq(invitations.organizationId, c.req.param("orgId")), eq(invitations.id, c.req.param("invitationId")),
        isNull(invitations.acceptedAt), isNull(invitations.revokedAt),
      )).returning({ id: invitations.id });
    if (!row) return c.json({ error: "NOT_FOUND" }, 404);
    return c.json({ revoked: true });
  });

  app.post("/organizations/:orgId/role-assignments", staff, async (c) => {
    const orgId = c.req.param("orgId");
    const input = CreateRoleAssignmentInputSchema.omit({ permissions: true }).safeParse(await readInput(c.req.raw));
    if (!input.success) return c.json({ error: "VALIDATION_ERROR" }, 400);
    const { userId, outletId, serviceInstanceId, role } = input.data;
    const outcome = await db.transaction(async (tx) => {
      if (!await isActiveWorkspaceScope(tx, orgId, input.data)) {
        return { error: "INVALID_WORKSPACE_SCOPE" as const, status: 400 as const };
      }
      const [member] = await tx.select({ id: memberships.id }).from(memberships)
        .where(and(eq(memberships.organizationId, orgId), eq(memberships.userId, userId), eq(memberships.status, "active")));
      if (!member) return { error: "MEMBER_NOT_FOUND" as const, status: 404 as const };
      const [existing] = await tx.select({ id: roleAssignments.id }).from(roleAssignments).where(and(
        eq(roleAssignments.organizationId, orgId), eq(roleAssignments.userId, userId), eq(roleAssignments.role, role),
        outletId ? eq(roleAssignments.outletId, outletId) : isNull(roleAssignments.outletId),
        serviceInstanceId ? eq(roleAssignments.serviceInstanceId, serviceInstanceId) : isNull(roleAssignments.serviceInstanceId),
        isNull(roleAssignments.revokedAt),
      )).limit(1);
      if (existing) return { assignment: existing, status: 200 as const };
      const assignment = {
        id: generateIdentityId("role"), organizationId: orgId, userId, outletId, serviceInstanceId, role,
        createdAt: new Date().toISOString(),
      };
      await tx.insert(roleAssignments).values(assignment);
      return { assignment: { id: assignment.id }, status: 201 as const };
    });
    if ("error" in outcome) return c.json({ error: outcome.error }, outcome.status);
    return c.json({ assignment: outcome.assignment }, outcome.status);
  });

  app.delete("/organizations/:orgId/role-assignments/:assignmentId", staff, async (c) => {
    const orgId = c.req.param("orgId");
    const assignmentId = c.req.param("assignmentId");
    const result = await db.transaction(async (tx) => {
      const [target] = await tx.select().from(roleAssignments).where(and(
        eq(roleAssignments.organizationId, orgId), eq(roleAssignments.id, assignmentId), isNull(roleAssignments.revokedAt),
      ));
      if (!target) return "NOT_FOUND";
      if (target.role === "owner" && !target.outletId && !target.serviceInstanceId) {
        const [remainingOwner] = await tx.select({ id: roleAssignments.id }).from(roleAssignments)
          .innerJoin(memberships, and(
            eq(memberships.organizationId, roleAssignments.organizationId), eq(memberships.userId, roleAssignments.userId),
          )).where(and(
            eq(roleAssignments.organizationId, orgId), eq(roleAssignments.role, "owner"), ne(roleAssignments.id, assignmentId),
            eq(memberships.status, "active"), isNull(roleAssignments.outletId),
            isNull(roleAssignments.serviceInstanceId), isNull(roleAssignments.revokedAt),
          )).limit(1);
        if (!remainingOwner) return "LAST_OWNER";
      }
      await tx.update(roleAssignments).set({ revokedAt: new Date().toISOString() }).where(eq(roleAssignments.id, assignmentId));
      return "REVOKED";
    });
    if (result === "NOT_FOUND") return c.json({ error: result }, 404);
    if (result === "LAST_OWNER") return c.json({ error: result }, 409);
    return c.json({ revoked: true });
  });
}
