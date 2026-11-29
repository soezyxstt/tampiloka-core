import type { RoleAssignment, TampilokaRole } from "./identity.js";

const ROLE_WEIGHT: Record<TampilokaRole, number> = {
  owner: 100,
  admin: 90,
  manager: 70,
  cashier: 40,
  kitchen: 40,
  staff: 30,
  viewer: 10,
};

export function getActiveRoleAssignments(
  assignments: readonly RoleAssignment[],
): RoleAssignment[] {
  return assignments.filter((a) => a.revokedAt === null);
}

export interface AccessCheckInput {
  assignments: readonly RoleAssignment[];
  organizationId: string;
  outletId?: string | null;
  serviceInstanceId?: string | null;
  allowedRoles?: readonly TampilokaRole[];
  requiredPermission?: string;
}

export interface AccessCheckResult {
  allowed: boolean;
  matchedAssignment: RoleAssignment | null;
  reason?: "no_active_assignment" | "role_not_allowed" | "missing_permission";
}

/**
 * Evaluates whether a user's active role assignments grant access to a given
 * organization, optional outlet, and optional service instance.
 *
 * A `null` outletId on an assignment means "all outlets in this organization".
 * A `null` serviceInstanceId on an assignment means "all services in this organization".
 */
export function evaluateRoleAccess(input: AccessCheckInput): AccessCheckResult {
  const active = getActiveRoleAssignments(input.assignments);
  const scoped = active.filter((assignment) => {
    if (assignment.organizationId !== input.organizationId) return false;
    if (
      input.outletId &&
      assignment.outletId !== null &&
      assignment.outletId !== input.outletId
    ) {
      return false;
    }
    if (
      input.serviceInstanceId &&
      assignment.serviceInstanceId !== null &&
      assignment.serviceInstanceId !== input.serviceInstanceId
    ) {
      return false;
    }
    return true;
  });

  if (scoped.length === 0) {
    return {
      allowed: false,
      matchedAssignment: null,
      reason: "no_active_assignment",
    };
  }

  // Sort highest privilege first so we return the strongest matching assignment.
  const sorted = [...scoped].sort(
    (a, b) => ROLE_WEIGHT[b.role] - ROLE_WEIGHT[a.role],
  );

  for (const assignment of sorted) {
    const roleOk =
      !input.allowedRoles ||
      input.allowedRoles.length === 0 ||
      input.allowedRoles.includes(assignment.role);
    if (!roleOk) continue;

    const permissionOk =
      !input.requiredPermission ||
      assignment.role === "owner" ||
      assignment.role === "admin" ||
      assignment.permissions.includes(input.requiredPermission);
    if (!permissionOk) continue;

    return { allowed: true, matchedAssignment: assignment };
  }

  if (input.allowedRoles && input.allowedRoles.length > 0) {
    const hasAnyAllowedRole = sorted.some((a) =>
      input.allowedRoles!.includes(a.role),
    );
    if (!hasAnyAllowedRole) {
      return {
        allowed: false,
        matchedAssignment: null,
        reason: "role_not_allowed",
      };
    }
  }

  return {
    allowed: false,
    matchedAssignment: null,
    reason: "missing_permission",
  };
}

export function getPrimaryRoleForOrganization(
  assignments: readonly RoleAssignment[],
  organizationId: string,
): TampilokaRole | null {
  const active = getActiveRoleAssignments(assignments).filter(
    (a) => a.organizationId === organizationId,
  );
  if (active.length === 0) return null;
  active.sort((a, b) => ROLE_WEIGHT[b.role] - ROLE_WEIGHT[a.role]);
  return active[0]!.role;
}
