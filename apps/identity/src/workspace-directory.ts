import { and, eq } from "drizzle-orm";
import type { IdentityDb } from "./db/index.js";
import { organizations, outlets, serviceInstances } from "./db/schema.js";

type DirectoryQuery = Pick<IdentityDb, "select">;

export function generateIdentityId(prefix: string) {
  return `${prefix}_${crypto.randomUUID().replace(/-/g, "")}`;
}

export async function findOrganization(db: DirectoryQuery, orgId: string) {
  const [organization] = await db.select().from(organizations).where(eq(organizations.id, orgId));
  return organization;
}

export async function findOutlet(db: DirectoryQuery, orgId: string, outletId: string) {
  const [outlet] = await db.select().from(outlets)
    .where(and(eq(outlets.organizationId, orgId), eq(outlets.id, outletId)));
  return outlet;
}

export async function findService(db: DirectoryQuery, orgId: string, serviceId: string) {
  const [service] = await db.select().from(serviceInstances)
    .where(and(eq(serviceInstances.organizationId, orgId), eq(serviceInstances.id, serviceId)));
  return service;
}

export async function isActiveWorkspaceScope(
  db: DirectoryQuery,
  orgId: string,
  scope: { outletId?: string | null; serviceInstanceId?: string | null },
) {
  const [organization, outlet, service] = await Promise.all([
    findOrganization(db, orgId),
    scope.outletId ? findOutlet(db, orgId, scope.outletId) : null,
    scope.serviceInstanceId ? findService(db, orgId, scope.serviceInstanceId) : null,
  ]);
  return organization?.status === "active"
    && (!scope.outletId || outlet?.status === "active")
    && (!scope.serviceInstanceId || service?.status === "active");
}
