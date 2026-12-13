import { describe, expect, it } from "vitest";
import {
  OrganizationSchema,
  OutletSchema,
  RoleAssignmentSchema,
  ServiceInstanceSchema,
  TampilokaJwtClaimsSchema,
  WorkspaceFeedbackInputSchema,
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

  it("matches longest normalized baseUrl path prefix and respects outlet scope", () => {
    const multiServiceWorkspace: WorkspaceEntry = {
      ...gp,
      services: [
        {
          id: "org-gp-svc-root",
          organizationId: "org-gp",
          serviceType: "landing",
          label: "Root",
          baseUrl: "https://gulapadi.tampiloka.site/",
          status: "active",
          metadata: {},
        },
        {
          id: "org-gp-svc-pos",
          organizationId: "org-gp",
          serviceType: "cafe",
          label: "POS",
          baseUrl: "https://gulapadi.tampiloka.site/pos/",
          status: "active",
          metadata: {},
        },
      ],
    };

    const matchedPos = resolvePostLoginDestination({
      workspaces: [multiServiceWorkspace],
      returnTo: "https://gulapadi.tampiloka.site/pos/checkout?outletId=org-gp-outlet-1",
    });
    expect(matchedPos).toEqual({
      action: "redirect_return_to",
      url: "https://gulapadi.tampiloka.site/pos/checkout?outletId=org-gp-outlet-1",
      organizationId: "org-gp",
      serviceInstanceId: "org-gp-svc-pos",
    });

    const deniedWrongOutlet = resolvePostLoginDestination({
      workspaces: [multiServiceWorkspace],
      returnTo: "https://gulapadi.tampiloka.site/pos/checkout?outletId=org-gp-outlet-2",
    });
    expect(deniedWrongOutlet.action).toBe("access_denied");

    // Prefix boundary check: /pos2 must NOT match /pos
    const matchedRoot = resolvePostLoginDestination({
      workspaces: [multiServiceWorkspace],
      returnTo: "https://gulapadi.tampiloka.site/pos2/info",
    });
    expect(matchedRoot).toEqual({
      action: "redirect_return_to",
      url: "https://gulapadi.tampiloka.site/pos2/info",
      organizationId: "org-gp",
      serviceInstanceId: "org-gp-svc-root",
    });
  });
});

describe("hardened contract schemas", () => {
  it("requires explicit status and revokedAt (no fail-open defaults)", () => {
    expect(
      OrganizationSchema.safeParse({
        id: "org-1",
        slug: "gp",
        name: "Gula Padi",
        createdAt: "2026-11-29T00:00:00.000Z",
      }).success,
    ).toBe(false);

    expect(
      OutletSchema.safeParse({
        id: "out-1",
        organizationId: "org-1",
        slug: "garut",
        name: "Garut",
      }).success,
    ).toBe(false);

    expect(
      ServiceInstanceSchema.safeParse({
        id: "svc-1",
        organizationId: "org-1",
        serviceType: "cafe",
        label: "Cafe",
        baseUrl: "https://gp.tampiloka.site",
      }).success,
    ).toBe(false);

    expect(
      RoleAssignmentSchema.safeParse({
        id: "ra-1",
        userId: "u-1",
        organizationId: "org-1",
        role: "cashier",
      }).success,
    ).toBe(false);

    expect(TampilokaJwtClaimsSchema.safeParse({ sub: "u-1" }).success).toBe(false);
    expect(
      TampilokaJwtClaimsSchema.safeParse({ sub: "u-1", exp: 1_900_000_000 }).success,
    ).toBe(true);
  });

  it("validates PNG and JPEG screenshots with single-pass whitespace-tolerant base64", () => {
    // 8-byte PNG signature + 4-byte length + IHDR
    const pngBase64 = "iVBORw0K\nGgoAAAANSUhEUg==";
    expect(
      WorkspaceFeedbackInputSchema.safeParse({
        source: "web",
        message: "Bug report",
        screenshot: { mimeType: "image/png", dataBase64: pngBase64 },
      }).success,
    ).toBe(true);

    // JPEG header FF D8 FF ... FF D9 (12 bytes -> 16 base64 chars)
    const jpegBase64 = "/9j/AAAAAAAAAAD/"; // ends with 0x00 0xFF (invalid)
    expect(
      WorkspaceFeedbackInputSchema.safeParse({
        source: "web",
        message: "Bug report",
        screenshot: { mimeType: "image/jpeg", dataBase64: jpegBase64 },
      }).success,
    ).toBe(false);

    // 12 bytes: FF D8 FF E0 00 10 4A 46 49 46 FF D9 -> "/9j/4AAQSkZJRv/Z"
    const validJpegBase64 = "/9j/4AAQSkZJRv/Z";
    expect(
      WorkspaceFeedbackInputSchema.safeParse({
        source: "mobile",
        message: "Bug report",
        screenshot: { mimeType: "image/jpeg", dataBase64: validJpegBase64 },
      }).success,
    ).toBe(true);
  });
});
