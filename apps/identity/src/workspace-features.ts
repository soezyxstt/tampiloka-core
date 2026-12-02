import { eq } from "drizzle-orm";
import { EntitlementCodeSchema } from "@tampiloka/contracts";
import type { IdentityDb } from "./db/index.js";
import { organizationEntitlements, outletEntitlements, outletGeofences } from "./db/schema.js";

export async function getWorkspaceFeatures(db: IdentityDb, organizationId: string, outletId?: string | null) {
  const [organization, outlet, geofences] = await Promise.all([
    db.select({ code: organizationEntitlements.code, enabled: organizationEntitlements.enabled })
      .from(organizationEntitlements).where(eq(organizationEntitlements.organizationId, organizationId)),
    outletId
      ? db.select({ code: outletEntitlements.code, enabled: outletEntitlements.enabled })
        .from(outletEntitlements).where(eq(outletEntitlements.outletId, outletId))
      : [],
    outletId
      ? db.select({
        latitude: outletGeofences.latitude, longitude: outletGeofences.longitude, radiusMeters: outletGeofences.radiusMeters,
      }).from(outletGeofences).where(eq(outletGeofences.outletId, outletId))
      : [],
  ]);
  const effective = new Map([...organization, ...outlet].map(({ code, enabled }) => [code, enabled]));
  return {
    entitlements: EntitlementCodeSchema.options.filter((code) => effective.get(code) === true),
    geofence: geofences[0] ?? null,
  };
}
