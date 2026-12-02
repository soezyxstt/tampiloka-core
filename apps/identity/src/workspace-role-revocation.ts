import { and, eq, isNull, ne } from "drizzle-orm";
import type { IdentityDb } from "./db/index.js";
import { memberships, roleAssignments } from "./db/schema.js";

type Transaction = Parameters<Parameters<IdentityDb["transaction"]>[0]>[0];
type Assignment = typeof roleAssignments.$inferSelect;

export async function revokeWorkspaceRole(db: IdentityDb, input: {
  assignmentId: string;
  organizationId?: string;
  authorize?: (tx: Transaction, target: Assignment) => Promise<boolean>;
}) {
  return db.transaction(async (tx) => {
    const [row] = await tx.select({ assignment: roleAssignments, memberStatus: memberships.status })
      .from(roleAssignments).leftJoin(memberships, and(
        eq(memberships.organizationId, roleAssignments.organizationId),
        eq(memberships.userId, roleAssignments.userId),
      )).where(and(
        eq(roleAssignments.id, input.assignmentId),
        input.organizationId ? eq(roleAssignments.organizationId, input.organizationId) : undefined,
      ));
    if (!row) return { error: "NOT_FOUND" as const, status: 404 as const };
    const target = row.assignment;
    if (input.authorize && !await input.authorize(tx, target)) {
      return { error: "FORBIDDEN" as const, status: 403 as const };
    }
    if (target.revokedAt) return { id: target.id, revokedAt: target.revokedAt };

    if (target.role === "owner" && !target.outletId && !target.serviceInstanceId && row.memberStatus === "active") {
      const [remainingOwner] = await tx.select({ id: roleAssignments.id }).from(roleAssignments)
        .innerJoin(memberships, and(
          eq(memberships.organizationId, roleAssignments.organizationId), eq(memberships.userId, roleAssignments.userId),
        )).where(and(
          eq(roleAssignments.organizationId, target.organizationId), eq(roleAssignments.role, "owner"),
          ne(roleAssignments.id, target.id), eq(memberships.status, "active"),
          isNull(roleAssignments.outletId), isNull(roleAssignments.serviceInstanceId), isNull(roleAssignments.revokedAt),
        )).limit(1);
      if (!remainingOwner) return { error: "LAST_OWNER" as const, status: 409 as const };
    }

    const revokedAt = new Date().toISOString();
    await tx.update(roleAssignments).set({ revokedAt }).where(eq(roleAssignments.id, target.id));
    return { id: target.id, revokedAt };
  });
}
