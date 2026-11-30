import { z } from "zod";
import {
  OrganizationSchema,
  OutletSchema,
  RoleAssignmentSchema,
  ServiceInstanceSchema,
  TampilokaRoleSchema,
  UserSummarySchema,
} from "./identity.js";
import { evaluateRoleAccess, getActiveRoleAssignments } from "./permissions.js";

export const WorkspaceEntrySchema = z.object({
  organization: OrganizationSchema,
  outlets: z.array(OutletSchema),
  services: z.array(ServiceInstanceSchema),
  roles: z.array(RoleAssignmentSchema),
  primaryRole: TampilokaRoleSchema,
});
export type WorkspaceEntry = z.infer<typeof WorkspaceEntrySchema>;

export const LastWorkspacePreferenceSchema = z.object({
  organizationId: z.string().min(1),
  outletId: z.string().nullable().optional(),
  serviceInstanceId: z.string().nullable().optional(),
  role: TampilokaRoleSchema.nullable().optional(),
});
export type LastWorkspacePreference = z.infer<
  typeof LastWorkspacePreferenceSchema
>;

export const PostLoginDestinationSchema = z.discriminatedUnion("action", [
  z.object({
    action: z.literal("redirect_return_to"),
    url: z.string().url(),
    organizationId: z.string(),
    serviceInstanceId: z.string().optional(),
  }),
  z.object({
    action: z.literal("open_workspace"),
    organizationId: z.string(),
    outletId: z.string().nullable(),
    serviceInstanceId: z.string().nullable(),
    url: z.string().url().nullable(),
  }),
  z.object({
    action: z.literal("select_business"),
  }),
  z.object({
    action: z.literal("no_business"),
    pendingInvitationCount: z.number().int().nonnegative(),
  }),
  z.object({
    action: z.literal("access_denied"),
    reason: z.string(),
  }),
]);
export type PostLoginDestination = z.infer<typeof PostLoginDestinationSchema>;

export const WorkspaceContextSchema = z.object({
  user: UserSummarySchema,
  workspaces: z.array(WorkspaceEntrySchema),
  pendingInvitationCount: z.number().int().nonnegative().default(0),
  recommendedDestination: PostLoginDestinationSchema,
});
export type WorkspaceContext = z.infer<typeof WorkspaceContextSchema>;

export interface ResolvePostLoginInput {
  workspaces: readonly WorkspaceEntry[];
  pendingInvitationCount?: number;
  returnTo?: string | null;
  lastWorkspace?: LastWorkspacePreference | null;
}

function findMatchingServiceForUrl(
  workspaces: readonly WorkspaceEntry[],
  returnTo: string,
): { workspace: WorkspaceEntry; serviceId: string } | null {
  let targetUrl: URL;
  try {
    targetUrl = new URL(returnTo);
  } catch {
    return null;
  }

  for (const ws of workspaces) {
    for (const svc of ws.services) {
      if (svc.status !== "active") continue;
      try {
        const svcUrl = new URL(svc.baseUrl);
        if (svcUrl.origin === targetUrl.origin) {
          return { workspace: ws, serviceId: svc.id };
        }
      } catch {
        continue;
      }
    }
  }
  return null;
}

/**
 * Pure post-login router implementing Tampiloka's UX matrix:
 * 1. Return to requested service URL (e.g., /kasir) if user still has active access; otherwise deny.
 * 2. Zero active workspaces -> show invitation / no-business state.
 * 3. Multiple businesses -> show business picker.
 * 4. Single business -> open last active workspace/outlet if still permitted, else default workspace.
 */
export function resolvePostLoginDestination(
  input: ResolvePostLoginInput,
): PostLoginDestination {
  const activeWorkspaces = input.workspaces.filter(
    (ws) =>
      ws.organization.status === "active" &&
      getActiveRoleAssignments(ws.roles).length > 0,
  );

  if (input.returnTo) {
    const matched = findMatchingServiceForUrl(activeWorkspaces, input.returnTo);
    if (!matched) {
      return {
        action: "access_denied",
        reason: "Akses ke layanan tujuan tidak ditemukan atau telah dicabut.",
      };
    }

    const activeRoles = getActiveRoleAssignments(matched.workspace.roles);
    const hasServiceAccess = activeRoles.some(
      (role) =>
        role.organizationId === matched.workspace.organization.id &&
        (role.serviceInstanceId === null ||
          role.serviceInstanceId === matched.serviceId),
    );

    if (!hasServiceAccess) {
      return {
        action: "access_denied",
        reason: "Akses ke layanan tujuan telah dicabut.",
      };
    }

    return {
      action: "redirect_return_to",
      url: input.returnTo,
      organizationId: matched.workspace.organization.id,
      serviceInstanceId: matched.serviceId,
    };
  }

  if (activeWorkspaces.length === 0) {
    return {
      action: "no_business",
      pendingInvitationCount: input.pendingInvitationCount ?? 0,
    };
  }

  if (activeWorkspaces.length > 1) {
    return { action: "select_business" };
  }

  const single = activeWorkspaces[0]!;
  const activeServices = single.services.filter((s) => s.status === "active");
  const activeOutlets = single.outlets.filter((o) => o.status === "active");

  if (
    input.lastWorkspace &&
    input.lastWorkspace.organizationId === single.organization.id
  ) {
    const check = evaluateRoleAccess({
      assignments: single.roles,
      organizationId: single.organization.id,
      outletId: input.lastWorkspace.outletId ?? undefined,
      serviceInstanceId: input.lastWorkspace.serviceInstanceId ?? undefined,
    });
    if (check.allowed) {
      const preferredService =
        activeServices.find(
          (s) => s.id === input.lastWorkspace?.serviceInstanceId,
        ) ?? activeServices[0];
      return {
        action: "open_workspace",
        organizationId: single.organization.id,
        outletId: input.lastWorkspace.outletId ?? activeOutlets[0]?.id ?? null,
        serviceInstanceId: preferredService?.id ?? null,
        url: preferredService?.baseUrl ?? null,
      };
    }
  }

  const defaultService = activeServices[0] ?? null;
  const activeRoles = getActiveRoleAssignments(single.roles);
  const scopedOutletId =
    activeRoles.find((r) => r.outletId !== null)?.outletId ??
    activeOutlets[0]?.id ??
    null;

  return {
    action: "open_workspace",
    organizationId: single.organization.id,
    outletId: scopedOutletId,
    serviceInstanceId: defaultService?.id ?? null,
    url: defaultService?.baseUrl ?? null,
  };
}
