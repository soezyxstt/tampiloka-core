import type { RoleAssignment, TampilokaRole } from "./identity.js";

export const ROLE_WEIGHT: Record<TampilokaRole, number> = {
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

/**
 * Prevents privilege escalation when inviting or assigning roles:
 * - Only `owner` may grant `owner` or `admin`.
 * - `admin` may grant `manager` and below.
 * - `manager` may grant strictly below `manager` (`cashier`, `kitchen`, `staff`, `viewer`).
 * - Lower roles cannot grant any role.
 */
export function canAssignRole(
  actorRole: TampilokaRole,
  targetRole: TampilokaRole,
): boolean {
  if (actorRole === "owner") return true;
  if (actorRole === "admin") {
    return ROLE_WEIGHT[targetRole] < ROLE_WEIGHT.admin;
  }
  if (actorRole === "manager") {
    return ROLE_WEIGHT[targetRole] < ROLE_WEIGHT.manager;
  }
  return false;
}

/**
 * Prevents lower-privileged actors from revoking equal or higher roles.
 * Only `owner` may revoke `owner` or `admin`.
 */
export function canRevokeRole(
  actorRole: TampilokaRole,
  targetRole: TampilokaRole,
): boolean {
  if (actorRole === "owner") return true;
  if (actorRole === "admin") {
    return ROLE_WEIGHT[targetRole] < ROLE_WEIGHT.admin;
  }
  return false;
}

export interface AccessCheckInput {
  assignments: readonly RoleAssignment[];
  organizationId: string;
  outletId?: string | null;
  serviceInstanceId?: string | null;
  /**
   * When true, ONLY organization-wide assignments (`outletId === null && serviceInstanceId === null`)
   * satisfy this check. Required for org-wide admin actions (creating outlets, registering services, etc.).
   */
  requireOrgWide?: boolean;
  allowedRoles?: readonly TampilokaRole[];
  requiredPermission?: string;
}

export interface AccessCheckResult {
  allowed: boolean;
  matchedAssignment: RoleAssignment | null;
  reason?:
    | "no_active_assignment"
    | "scope_violation"
    | "role_not_allowed"
    | "missing_permission";
}

/**
 * Strictly evaluates whether a user's active role assignments grant access to a given
 * organization, outlet, and service instance.
 *
 * Security invariants:
 * 1. If `requireOrgWide` is true, outlet-scoped or service-scoped assignments are NEVER accepted.
 * 2. If `outletId` is null/omitted on a check, outlet-scoped assignments are NOT accepted for org-wide checks
 *    unless `outletId` is explicitly specified to match that outlet.
 * 3. If `serviceInstanceId` is null/omitted on a check, service-scoped assignments are NOT accepted unless
 *    `serviceInstanceId` is explicitly specified to match that service.
 */
export function evaluateRoleAccess(input: AccessCheckInput): AccessCheckResult {
  const active = getActiveRoleAssignments(input.assignments).filter(
    (a) => a.organizationId === input.organizationId,
  );

  if (active.length === 0) {
    return {
      allowed: false,
      matchedAssignment: null,
      reason: "no_active_assignment",
    };
  }

  const scoped = active.filter((assignment) => {
    if (input.requireOrgWide) {
      return (
        assignment.outletId === null && assignment.serviceInstanceId === null
      );
    }

    // Outlet boundary check:
    // - Org-wide assignment (outletId === null) covers any outlet.
    // - Outlet-scoped assignment ONLY covers that exact outletId.
    if (assignment.outletId !== null) {
      if (!input.outletId || assignment.outletId !== input.outletId) {
        return false;
      }
    }

    // Service boundary check:
    // - All-service assignment (serviceInstanceId === null) covers any service.
    // - Service-scoped assignment ONLY covers that exact serviceInstanceId.
    if (assignment.serviceInstanceId !== null) {
      if (
        !input.serviceInstanceId ||
        assignment.serviceInstanceId !== input.serviceInstanceId
      ) {
        return false;
      }
    }

    return true;
  });

  if (scoped.length === 0) {
    return {
      allowed: false,
      matchedAssignment: null,
      reason: "scope_violation",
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

/**
 * Checks whether an actor can grant (or invite) a target role within the specified org/outlet/service scope.
 * Enforces BOTH scope containment (outlet-scoped actor cannot grant org-wide or other-outlet access)
 * AND non-escalation (`canAssignRole`).
 */
export function evaluateRoleGrantPermission(input: {
  actorAssignments: readonly RoleAssignment[];
  organizationId: string;
  targetRole: TampilokaRole;
  targetOutletId?: string | null;
  targetServiceInstanceId?: string | null;
}): { allowed: boolean; reason?: string } {
  const scopeCheck = evaluateRoleAccess({
    assignments: input.actorAssignments,
    organizationId: input.organizationId,
    outletId: input.targetOutletId ?? null,
    serviceInstanceId: input.targetServiceInstanceId ?? null,
    requireOrgWide:
      !input.targetOutletId && !input.targetServiceInstanceId,
    allowedRoles: ["owner", "admin", "manager"],
  });

  if (!scopeCheck.allowed || !scopeCheck.matchedAssignment) {
    return { allowed: false, reason: scopeCheck.reason ?? "scope_violation" };
  }

  if (!canAssignRole(scopeCheck.matchedAssignment.role, input.targetRole)) {
    return { allowed: false, reason: "privilege_escalation_denied" };
  }

  return { allowed: true };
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
