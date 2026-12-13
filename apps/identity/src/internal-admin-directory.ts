import { and, asc, eq, like, or } from "drizzle-orm";
import { z } from "zod";
import {
  CreateOrganizationInputSchema, CreateOutletInputSchema, CreateServiceInstanceInputSchema,
  EntityStatusSchema, OutletGeofenceSchema,
} from "@tampiloka/contracts";
import type { IdentityDb } from "./db/index.js";
import { clientLandings, organizations, outletGeofences, outlets, serviceDomains, serviceInstances } from "./db/schema.js";
import type { AdminGuard, AdminRoutes } from "./internal-admin.js";
import { readInput } from "./request.js";
import {
  claimServiceDomain,
  isLoopbackHostname,
  ServiceHostnameConflictError,
  serviceHostname,
  serviceHostnameIsClaimed,
} from "./service-hosts.js";
import { findOrganization, findOutlet, findService, generateIdentityId } from "./workspace-directory.js";
import { invalidateWorkspaceFeaturesCache } from "./workspace-features.js";

const updateOrganization = CreateOrganizationInputSchema.pick({ name: true })
  .extend({ status: EntityStatusSchema }).partial();
const updateOutlet = CreateOutletInputSchema.pick({ name: true, timezone: true })
  .extend({ status: EntityStatusSchema }).partial();
const updateService = CreateServiceInstanceInputSchema.pick({ label: true, baseUrl: true })
  .extend({ status: EntityStatusSchema }).partial();
const domainInput = z.object({
  hostname: z.string().trim().toLowerCase().max(253).regex(
    /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/,
  ),
});

export function registerAdminDirectory(
  app: AdminRoutes,
  db: IdentityDb,
  requireGrant: AdminGuard,
  trustServiceUrl: (url: string) => boolean,
) {
  const directory = requireGrant("directory");

  app.get("/organizations", async (c) => {
    const search = c.req.query("q")?.trim().slice(0, 100);
    const offset = z.coerce.number().int().min(0).max(1_000_000).catch(0).parse(c.req.query("offset"));
    const pageSize = 50;
    const rows = await db.select({
      id: organizations.id, name: organizations.name, slug: organizations.slug, status: organizations.status,
    }).from(organizations)
      .where(search ? or(like(organizations.name, `%${search}%`), like(organizations.slug, `%${search}%`)) : undefined)
      .orderBy(asc(organizations.name), asc(organizations.id)).limit(pageSize + 1).offset(offset);
    return c.json({ organizations: rows.slice(0, pageSize), nextOffset: rows.length > pageSize ? offset + pageSize : null });
  });

  app.post("/organizations", directory, async (c) => {
    const input = CreateOrganizationInputSchema.safeParse(await readInput(c.req.raw));
    if (!input.success) return c.json({ error: "VALIDATION_ERROR" }, 400);
    const now = new Date().toISOString();
    const [row] = await db.insert(organizations).values({
      ...input.data, id: generateIdentityId("org"), createdAt: now, updatedAt: now,
    }).onConflictDoNothing({ target: organizations.slug }).returning();
    if (!row) return c.json({ error: "ORGANIZATION_SLUG_EXISTS" }, 409);
    return c.json({ organization: row }, 201);
  });

  app.patch("/organizations/:orgId", directory, async (c) => {
    const input = updateOrganization.safeParse(await readInput(c.req.raw));
    if (!input.success || Object.keys(input.data).length === 0) return c.json({ error: "VALIDATION_ERROR" }, 400);
    const [row] = await db.update(organizations).set({ ...input.data, updatedAt: new Date().toISOString() })
      .where(eq(organizations.id, c.req.param("orgId"))).returning();
    if (!row) return c.json({ error: "NOT_FOUND" }, 404);
    return c.json({ organization: row });
  });

  app.get("/organizations/:orgId/resources", async (c) => {
    const capabilities = c.get("capabilities");
    const canManageDirectory = capabilities.includes("directory");
    const canManageStaff = capabilities.includes("staff");
    if (!canManageDirectory && !canManageStaff && !capabilities.includes("entitlements")) {
      return c.json({ error: "FORBIDDEN" }, 403);
    }
    const orgId = c.req.param("orgId");
    const [organization, outletRows, serviceRows] = await Promise.all([
      findOrganization(db, orgId),
      db.select({
        id: outlets.id, slug: outlets.slug, name: outlets.name, timezone: outlets.timezone,
        status: outlets.status,
        geofence: {
          latitude: outletGeofences.latitude, longitude: outletGeofences.longitude, radiusMeters: outletGeofences.radiusMeters,
        },
      }).from(outlets).leftJoin(outletGeofences, eq(outlets.id, outletGeofences.outletId))
        .where(eq(outlets.organizationId, orgId)).orderBy(asc(outlets.name), asc(outlets.id)),
      db.select({
        id: serviceInstances.id, serviceType: serviceInstances.serviceType, label: serviceInstances.label,
        baseUrl: serviceInstances.baseUrl, status: serviceInstances.status,
      }).from(serviceInstances).where(eq(serviceInstances.organizationId, orgId))
        .orderBy(asc(serviceInstances.label), asc(serviceInstances.id)),
    ]);
    if (!organization) return c.json({ error: "NOT_FOUND" }, 404);
    return c.json({
      organization: { id: organization.id, name: organization.name, slug: organization.slug, status: organization.status },
      outlets: outletRows.map((outlet) => ({ ...outlet, geofence: canManageDirectory ? outlet.geofence : null })),
      services: canManageDirectory || canManageStaff
        ? serviceRows.map((service) => ({ ...service, baseUrl: canManageDirectory ? service.baseUrl : null }))
        : [],
    });
  });

  app.post("/organizations/:orgId/outlets", directory, async (c) => {
    const input = CreateOutletInputSchema.safeParse(await readInput(c.req.raw));
    if (!input.success) return c.json({ error: "VALIDATION_ERROR" }, 400);
    const orgId = c.req.param("orgId");
    if (!await findOrganization(db, orgId)) return c.json({ error: "NOT_FOUND" }, 404);
    const [row] = await db.insert(outlets).values({
      ...input.data, id: generateIdentityId("out"), organizationId: orgId, createdAt: new Date().toISOString(),
    }).onConflictDoNothing({ target: [outlets.organizationId, outlets.slug] }).returning();
    if (!row) return c.json({ error: "OUTLET_SLUG_EXISTS" }, 409);
    return c.json({ outlet: row }, 201);
  });

  app.patch("/organizations/:orgId/outlets/:outletId", directory, async (c) => {
    const input = updateOutlet.safeParse(await readInput(c.req.raw));
    if (!input.success || Object.keys(input.data).length === 0) return c.json({ error: "VALIDATION_ERROR" }, 400);
    const [row] = await db.update(outlets).set(input.data).where(and(
      eq(outlets.organizationId, c.req.param("orgId")), eq(outlets.id, c.req.param("outletId")),
    )).returning();
    if (!row) return c.json({ error: "NOT_FOUND" }, 404);
    return c.json({ outlet: row });
  });

  app.put("/organizations/:orgId/outlets/:outletId/geofence", directory, async (c) => {
    const input = OutletGeofenceSchema.nullable().safeParse(await readInput(c.req.raw));
    const outletId = c.req.param("outletId");
    if (!input.success) return c.json({ error: "VALIDATION_ERROR" }, 400);
    if (!await findOutlet(db, c.req.param("orgId"), outletId)) return c.json({ error: "NOT_FOUND" }, 404);
    if (input.data === null) {
      await db.delete(outletGeofences).where(eq(outletGeofences.outletId, outletId));
    } else {
      await db.insert(outletGeofences).values({ outletId, ...input.data })
        .onConflictDoUpdate({ target: outletGeofences.outletId, set: input.data });
    }
    invalidateWorkspaceFeaturesCache(db, c.req.param("orgId"));
    return c.json({ geofence: input.data });
  });

  app.post("/organizations/:orgId/services", directory, async (c) => {
    const input = CreateServiceInstanceInputSchema.safeParse(await readInput(c.req.raw));
    const orgId = c.req.param("orgId");
    if (!input.success) return c.json({ error: "VALIDATION_ERROR" }, 400);
    const hostname = serviceHostname(input.data.baseUrl);
    if (!hostname || !trustServiceUrl(input.data.baseUrl)) return c.json({ error: "UNTRUSTED_SERVICE_ORIGIN" }, 400);
    if (!await findOrganization(db, orgId)) return c.json({ error: "NOT_FOUND" }, 404);
    const id = generateIdentityId("svc");
    const now = new Date().toISOString();
    let row: typeof serviceInstances.$inferSelect | undefined;
    try {
      row = await db.transaction(async (tx) => {
        if (await serviceHostnameIsClaimed(tx, hostname, id)) return;
        const [created] = await tx.insert(serviceInstances).values({
          id, organizationId: orgId, serviceType: input.data.serviceType,
          label: input.data.label, baseUrl: input.data.baseUrl, metadataJson: JSON.stringify(input.data.metadata ?? {}),
          createdAt: now,
        }).returning();
        await claimServiceDomain(tx, hostname, id, now);
        return created;
      });
    } catch (error) {
      if (error instanceof ServiceHostnameConflictError) {
        return c.json({ error: "SERVICE_HOSTNAME_IN_USE" }, 409);
      }
      throw error;
    }
    if (!row) return c.json({ error: "SERVICE_HOSTNAME_IN_USE" }, 409);
    return c.json({ service: row }, 201);
  });

  app.patch("/organizations/:orgId/services/:serviceId", directory, async (c) => {
    const input = updateService.safeParse(await readInput(c.req.raw));
    if (!input.success || Object.keys(input.data).length === 0) return c.json({ error: "VALIDATION_ERROR" }, 400);
    const hostname = input.data.baseUrl && serviceHostname(input.data.baseUrl);
    if (input.data.baseUrl && (!hostname || !trustServiceUrl(input.data.baseUrl))) {
      return c.json({ error: "UNTRUSTED_SERVICE_ORIGIN" }, 400);
    }
    const orgId = c.req.param("orgId");
    const serviceId = c.req.param("serviceId");
    const now = new Date().toISOString();
    let result:
      | { error: "NOT_FOUND"; status: 404 }
      | { error: "MANAGED_SERVICE_ORIGIN" | "SERVICE_HOSTNAME_IN_USE"; status: 409 }
      | { row: typeof serviceInstances.$inferSelect; error?: undefined };
    try {
      result = await db.transaction(async (tx) => {
        const [existing] = await tx.select().from(serviceInstances).where(and(
          eq(serviceInstances.organizationId, orgId), eq(serviceInstances.id, serviceId),
        ));
        if (!existing) return { error: "NOT_FOUND" as const, status: 404 as const };
        const oldHostname = serviceHostname(existing.baseUrl, true);
        const hostnameChanged = Boolean(hostname && input.data.baseUrl !== existing.baseUrl);
        if (hostnameChanged && hostname) {
          const [managed] = await tx.select({ projectId: clientLandings.projectId })
            .from(clientLandings).where(eq(clientLandings.serviceId, serviceId));
          if (managed) return { error: "MANAGED_SERVICE_ORIGIN" as const, status: 409 as const };
          if (await serviceHostnameIsClaimed(tx, hostname, serviceId)) {
            return { error: "SERVICE_HOSTNAME_IN_USE" as const, status: 409 as const };
          }
        }
        const [row] = await tx.update(serviceInstances).set(input.data)
          .where(eq(serviceInstances.id, serviceId)).returning();
        if (hostnameChanged && hostname) {
          await claimServiceDomain(tx, hostname, serviceId, now);
          if (oldHostname && oldHostname !== hostname && !isLoopbackHostname(oldHostname)) {
            await tx.delete(serviceDomains).where(and(
              eq(serviceDomains.serviceInstanceId, serviceId),
              eq(serviceDomains.hostname, oldHostname),
            ));
          }
        }
        return { row };
      });
    } catch (error) {
      if (error instanceof ServiceHostnameConflictError) {
        return c.json({ error: "SERVICE_HOSTNAME_IN_USE" }, 409);
      }
      throw error;
    }
    if (result.error) return c.json({ error: result.error }, result.status);
    return c.json({ service: result.row });
  });

  const serviceDomainRoute = "/organizations/:orgId/services/:serviceId/domains";
  app.get(serviceDomainRoute, directory, async (c) => {
    const service = await findService(db, c.req.param("orgId"), c.req.param("serviceId"));
    if (!service) return c.json({ error: "NOT_FOUND" }, 404);
    const domains = await db.select().from(serviceDomains)
      .where(eq(serviceDomains.serviceInstanceId, service.id)).orderBy(asc(serviceDomains.hostname));
    return c.json({ domains });
  });

  app.post(serviceDomainRoute, directory, async (c) => {
    const input = domainInput.safeParse(await readInput(c.req.raw));
    if (!input.success) return c.json({ error: "VALIDATION_ERROR" }, 400);
    const service = await findService(db, c.req.param("orgId"), c.req.param("serviceId"));
    if (!service) return c.json({ error: "NOT_FOUND" }, 404);
    const row = await db.transaction(async (tx) => {
      if (await serviceHostnameIsClaimed(tx, input.data.hostname, service.id)) return;
      const [created] = await tx.insert(serviceDomains).values({
        hostname: input.data.hostname, serviceInstanceId: service.id, createdAt: new Date().toISOString(),
      }).onConflictDoNothing({ target: serviceDomains.hostname }).returning();
      return created;
    });
    if (!row) return c.json({ error: "DOMAIN_ALREADY_REGISTERED" }, 409);
    return c.json({ domain: row }, 201);
  });

  app.delete(`${serviceDomainRoute}/:hostname`, directory, async (c) => {
    const service = await findService(db, c.req.param("orgId"), c.req.param("serviceId"));
    if (!service) return c.json({ error: "NOT_FOUND" }, 404);
    const [row] = await db.delete(serviceDomains).where(and(
      eq(serviceDomains.serviceInstanceId, service.id), eq(serviceDomains.hostname, c.req.param("hostname")),
    )).returning({ hostname: serviceDomains.hostname });
    if (!row) return c.json({ error: "NOT_FOUND" }, 404);
    return c.json({ removed: true });
  });
}
