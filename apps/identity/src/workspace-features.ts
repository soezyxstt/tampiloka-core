import { eq } from "drizzle-orm";
import { EntitlementCodeSchema } from "@tampiloka/contracts";
import type { IdentityDb } from "./db/index.js";
import { organizationEntitlements, outletEntitlements, outletGeofences } from "./db/schema.js";

export interface WorkspaceFeatures {
  entitlements: (typeof EntitlementCodeSchema.options)[number][];
  geofence: {
    latitude: number;
    longitude: number;
    radiusMeters: number;
  } | null;
}

const FEATURES_CACHE_TTL_MS = 30_000;
const FEATURES_CACHE_MAX_ENTRIES = 500;

type CachedFeatures = {
  value: WorkspaceFeatures;
  expiresAt: number;
};

const featuresCacheByDb = new WeakMap<IdentityDb, Map<string, CachedFeatures>>();
const featuresGenerationByDb = new WeakMap<IdentityDb, number>();

function getDbCache(db: IdentityDb): Map<string, CachedFeatures> {
  let cache = featuresCacheByDb.get(db);
  if (!cache) {
    cache = new Map();
    featuresCacheByDb.set(db, cache);
  }
  return cache;
}

export function invalidateWorkspaceFeaturesCache(db: IdentityDb, organizationId: string): void {
  featuresGenerationByDb.set(db, (featuresGenerationByDb.get(db) ?? 0) + 1);
  const cache = featuresCacheByDb.get(db);
  if (!cache) return;
  const prefix = `${organizationId}:`;
  for (const key of cache.keys()) {
    if (key.startsWith(prefix)) cache.delete(key);
  }
}

export async function getWorkspaceFeatures(
  db: IdentityDb,
  organizationId: string,
  outletId?: string | null,
): Promise<WorkspaceFeatures> {
  const cache = getDbCache(db);
  const cacheKey = `${organizationId}:${outletId ?? ""}`;
  const now = Date.now();
  const cached = cache.get(cacheKey);
  if (cached && cached.expiresAt > now) {
    return cached.value;
  }

  const generationBefore = featuresGenerationByDb.get(db) ?? 0;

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
  const value: WorkspaceFeatures = {
    entitlements: EntitlementCodeSchema.options.filter((code) => effective.get(code) === true),
    geofence: geofences[0] ?? null,
  };

  if ((featuresGenerationByDb.get(db) ?? 0) === generationBefore) {
    if (cache.size >= FEATURES_CACHE_MAX_ENTRIES) {
      const oldestKey = cache.keys().next().value;
      if (oldestKey !== undefined) cache.delete(oldestKey);
    }
    cache.set(cacheKey, { value, expiresAt: Date.now() + FEATURES_CACHE_TTL_MS });
  }
  return value;
}
