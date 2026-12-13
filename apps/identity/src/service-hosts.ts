import { and, eq, ne, sql } from "drizzle-orm";
import type { IdentityDb } from "./db/index.js";
import { serviceDomains, serviceInstances } from "./db/schema.js";

export type IdentityTransaction = Parameters<Parameters<IdentityDb["transaction"]>[0]>[0];

export class ServiceHostnameConflictError extends Error {
  constructor() {
    super("SERVICE_HOSTNAME_IN_USE");
  }
}

export function isLoopbackHostname(hostname: string): boolean {
  return hostname === "localhost" || hostname === "127.0.0.1" || hostname === "[::1]";
}

export function serviceHostname(raw: string, allowLegacyUserInfo = false): string | null {
  try {
    const url = new URL(raw);
    if ((url.protocol !== "https:" && url.protocol !== "http:") || (!allowLegacyUserInfo && (url.username || url.password))) return null;
    return url.hostname.toLowerCase().replace(/\.$/, "");
  } catch {
    return null;
  }
}

/** Call from the same write transaction as the service or domain change. */
export async function serviceHostnameIsClaimed(
  db: IdentityDb | IdentityTransaction,
  hostname: string,
  serviceId: string,
): Promise<boolean> {
  // Independent local services commonly use the same loopback host on different ports.
  if (isLoopbackHostname(hostname)) return false;
  const [domain] = await db.select({ serviceId: serviceDomains.serviceInstanceId })
    .from(serviceDomains).where(eq(serviceDomains.hostname, hostname));
  if (domain) return domain.serviceId !== serviceId;
  // Backward-compatibility check limited to legacy service_instances rows that
  // have no maintained row in service_domains (indexed via service_domains_instance_idx).
  const legacy = await db.select({ id: serviceInstances.id, url: serviceInstances.baseUrl })
    .from(serviceInstances)
    .where(and(
      ne(serviceInstances.id, serviceId),
      sql`NOT EXISTS (SELECT 1 FROM service_domains WHERE service_domains.service_instance_id = ${serviceInstances.id})`,
    ));
  return legacy.some((row) => serviceHostname(row.url, true) === hostname);
}

/**
 * Claim `hostname` in `service_domains` for an already-inserted `serviceId`
 * inside a write transaction. Throws `ServiceHostnameConflictError` (rolling
 * back the transaction) if a concurrent writer claimed the hostname first.
 */
export async function claimServiceDomain(
  tx: IdentityTransaction,
  hostname: string,
  serviceId: string,
  createdAt: string,
): Promise<void> {
  if (isLoopbackHostname(hostname)) return;
  const [inserted] = await tx.insert(serviceDomains).values({
    hostname,
    serviceInstanceId: serviceId,
    createdAt,
  }).onConflictDoNothing({ target: serviceDomains.hostname })
    .returning({ serviceId: serviceDomains.serviceInstanceId });
  if (inserted) return;
  const [owner] = await tx.select({ serviceId: serviceDomains.serviceInstanceId })
    .from(serviceDomains).where(eq(serviceDomains.hostname, hostname));
  if (!owner || owner.serviceId !== serviceId) {
    throw new ServiceHostnameConflictError();
  }
}
