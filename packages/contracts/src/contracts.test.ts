import { describe, expect, it } from "vitest";
import {
  canAssignRole,
  evaluateRoleAccess,
  evaluateRoleGrantPermission,
  resolvePostLoginDestination,
  type RoleAssignment,
  type WorkspaceEntry,
} from "./index.js";

function makeWorkspace(
  id: string,
  slug: string,
  roles: RoleAssignment[],
  baseUrl = `https://${slug}.tampiloka.site`,
): WorkspaceEntry {
  return {
    organization: {
      id,
      slug,
      name: slug,
      status: "active",
      createdAt: "2026-11-29T00:00:00.000Z",
    },
    outlets: [
      {
        id: `${id}-outlet-1`,
        organizationId: id,
        slug: "garut",
        name: "Garut",
        timezone: "Asia/Jakarta",
        status: "active",
      },
      {
        id: `${id}-outlet-2`,
        organizationId: id,
        slug: "bandung",
        name: "Bandung",
        timezone: "Asia/Jakarta",
        status: "active",
      },
    ],
    services: [
      {
        id: `${id}-svc-cafe`,
        organizationId: id,
        serviceType: "cafe",
        label: "Cafe POS",
        baseUrl,
        status: "active",
        metadata: {},
      },
    ],
    roles,
    primaryRole: roles[0]?.role ?? "viewer",
  };
}

describe("evaluateRoleAccess", () => {
  const assignments: RoleAssignment[] = [
    {
      id: "ra-1",
      userId: "u-budi",
      organizationId: "org-gp",
      outletId: "org-gp-outlet-1",
      serviceInstanceId: null,
      role: "cashier",
      permissions: ["pos:checkout"],
      revokedAt: null,
    },
    {
      id: "ra-2",
      userId: "u-budi",
      organizationId: "org-gp",
      outletId: "org-gp-outlet-2",
      serviceInstanceId: null,
      role: "viewer",
      permissions: [],
      revokedAt: null,
    },
    {
      id: "ra-3",
      userId: "u-budi",
      organizationId: "org-aruna",
      outletId: null,
      serviceInstanceId: null,
      role: "manager",
      permissions: [],
      revokedAt: "2026-11-29T10:00:00.000Z",
    },
  ];

  it("allows cashier in Garut outlet", () => {
    const res = evaluateRoleAccess({
      assignments,
      organizationId: "org-gp",
      outletId: "org-gp-outlet-1",
      allowedRoles: ["cashier", "manager", "owner"],
    });
    expect(res.allowed).toBe(true);
    expect(res.matchedAssignment?.role).toBe("cashier");
  });

  it("denies cashier role in Bandung outlet where user is only viewer", () => {
    const res = evaluateRoleAccess({
      assignments,
      organizationId: "org-gp",
      outletId: "org-gp-outlet-2",
      allowedRoles: ["cashier", "manager", "owner"],
    });
    expect(res.allowed).toBe(false);
    expect(res.reason).toBe("role_not_allowed");
  });

  it("denies revoked assignment", () => {
    const res = evaluateRoleAccess({
      assignments,
      organizationId: "org-aruna",
    });
    expect(res.allowed).toBe(false);
    expect(res.reason).toBe("no_active_assignment");
  });

  it("denies outlet-scoped assignment when org-wide check is requested", () => {
    const res = evaluateRoleAccess({
      assignments,
      organizationId: "org-gp",
      requireOrgWide: true,
    });
    expect(res.allowed).toBe(false);
    expect(res.reason).toBe("scope_violation");
  });

  it("prevents privilege escalation and cross-outlet invitation", () => {
    expect(canAssignRole("manager", "owner")).toBe(false);
    expect(canAssignRole("manager", "admin")).toBe(false);
    expect(canAssignRole("manager", "manager")).toBe(false);
    expect(canAssignRole("manager", "cashier")).toBe(true);
    expect(canAssignRole("admin", "owner")).toBe(false);
    expect(canAssignRole("admin", "manager")).toBe(true);
    expect(canAssignRole("owner", "owner")).toBe(true);

    const garutManager: RoleAssignment[] = [
      {
        id: "ra-mgr",
        userId: "u-mgr",
        organizationId: "org-gp",
        outletId: "org-gp-outlet-1",
        serviceInstanceId: null,
        role: "manager",
        permissions: [],
        revokedAt: null,
      },
    ];

    // Garut manager CAN invite cashier to Garut
    expect(
      evaluateRoleGrantPermission({
        actorAssignments: garutManager,
        organizationId: "org-gp",
        targetOutletId: "org-gp-outlet-1",
        targetRole: "cashier",
      }).allowed,
    ).toBe(true);

    // Garut manager CANNOT invite owner to Garut
    expect(
      evaluateRoleGrantPermission({
        actorAssignments: garutManager,
        organizationId: "org-gp",
        targetOutletId: "org-gp-outlet-1",
        targetRole: "owner",
      }),
    ).toEqual({ allowed: false, reason: "privilege_escalation_denied" });

    // Garut manager CANNOT invite cashier to Bandung
    expect(
      evaluateRoleGrantPermission({
        actorAssignments: garutManager,
        organizationId: "org-gp",
        targetOutletId: "org-gp-outlet-2",
        targetRole: "cashier",
      }).allowed,
    ).toBe(false);

    // Garut manager CANNOT invite org-wide cashier
    expect(
      evaluateRoleGrantPermission({
        actorAssignments: garutManager,
        organizationId: "org-gp",
        targetOutletId: null,
        targetRole: "cashier",
      }).allowed,
    ).toBe(false);
  });
});

describe("resolvePostLoginDestination", () => {
  const gp = makeWorkspace("org-gp", "gulapadi", [
    {
      id: "ra-1",
      userId: "u-1",
      organizationId: "org-gp",
      outletId: "org-gp-outlet-1",
      serviceInstanceId: null,
      role: "cashier",
      permissions: [],
      revokedAt: null,
    },
  ]);

  const aruna = makeWorkspace("org-aruna", "aruna", [
    {
      id: "ra-2",
      userId: "u-1",
      organizationId: "org-aruna",
      outletId: null,
      serviceInstanceId: null,
      role: "manager",
      permissions: [],
      revokedAt: null,
    },
  ]);

  it("opens directly when user has one business", () => {
    const dest = resolvePostLoginDestination({ workspaces: [gp] });
    expect(dest.action).toBe("open_workspace");
    if (dest.action === "open_workspace") {
      expect(dest.organizationId).toBe("org-gp");
      expect(dest.outletId).toBe("org-gp-outlet-1");
    }
  });

  it("shows business picker when user has multiple businesses", () => {
    const dest = resolvePostLoginDestination({ workspaces: [gp, aruna] });
    expect(dest).toEqual({ action: "select_business" });
  });

  it("returns to requested kasir URL when user has active access", () => {
    const dest = resolvePostLoginDestination({
      workspaces: [gp, aruna],
      returnTo: "https://gulapadi.tampiloka.site/kasir",
    });
    expect(dest.action).toBe("redirect_return_to");
    if (dest.action === "redirect_return_to") {
      expect(dest.url).toBe("https://gulapadi.tampiloka.site/kasir");
    }
  });

  it("denies returnTo when access to that service was revoked or missing", () => {
    const dest = resolvePostLoginDestination({
      workspaces: [aruna],
      returnTo: "https://gulapadi.tampiloka.site/kasir",
    });
    expect(dest.action).toBe("access_denied");
  });

  it("returns no_business when user has no active workspaces", () => {
    const dest = resolvePostLoginDestination({
      workspaces: [],
      pendingInvitationCount: 2,
    });
    expect(dest).toEqual({ action: "no_business", pendingInvitationCount: 2 });
  });
});
