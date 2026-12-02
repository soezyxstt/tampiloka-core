import { eq } from "drizzle-orm";
import type { IdentityDb } from "./db/index.js";
import { serviceDomains, serviceInstances } from "./db/schema.js";

export type IdentityTransaction = Parameters<Parameters<IdentityDb["transaction"]>[0]>[0];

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
  if (["localhost", "127.0.0.1", "[::1]"].includes(hostname)) return false;
  const [domain] = await db.select({ serviceId: serviceDomains.serviceInstanceId })
    .from(serviceDomains).where(eq(serviceDomains.hostname, hostname));
  if (domain && domain.serviceId !== serviceId) return true;
  const legacy = await db.select({ id: serviceInstances.id, url: serviceInstances.baseUrl })
    .from(serviceInstances);
  return legacy.some((row) => row.id !== serviceId && serviceHostname(row.url, true) === hostname);
}
