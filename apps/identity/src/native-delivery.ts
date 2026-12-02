import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import { and, asc, desc, eq, gt, inArray, isNull, lt, lte, ne, or } from "drizzle-orm";
import { z } from "zod";
import type { IdentityDb } from "./db/index.js";
import {
  memberships, nativeOrderNotices, nativePushDeliveries, nativePushDevices,
  organizations, outlets, roleAssignments, serviceInstances,
} from "./db/schema.js";
import { deliverNativeNotice, type NativeDeliveryOptions, type NativeProvider } from "./native-providers.js";

const identifier = z.string().regex(/^[A-Za-z0-9_-]{1,128}$/);
const scopeInput = z.object({ orgId: identifier, outletId: identifier, serviceId: identifier });
const registrationInput = scopeInput.extend({
  installationId: z.string().uuid(),
  provider: z.enum(["fcm", "apns"]),
  token: z.string().regex(/^[A-Za-z0-9_:-]{16,4096}$/),
});
const publisherInput = scopeInput.extend({ orderId: identifier });
const roles = ["owner", "admin", "manager", "cashier", "kitchen"];
const noticeLifetime = 5 * 60_000;
const installationLifetime = 24 * 60 * 60_000;
const noticeText = { title: "Tampiloka · Pesanan baru", body: "Buka ruang kerja untuk melihat antrean pesanan." };
const utf8 = new TextEncoder();
type Scope = z.infer<typeof scopeInput>;

function scoped(table: typeof nativeOrderNotices | typeof nativePushDevices, scope: Scope) {
  return and(eq(table.orgId, scope.orgId), eq(table.outletId, scope.outletId), eq(table.serviceId, scope.serviceId));
}

async function activeCafeScope(db: IdentityDb, scope: Scope) {
  const [row] = await db.select({ id: organizations.id }).from(organizations)
    .innerJoin(outlets, and(eq(outlets.organizationId, organizations.id), eq(outlets.id, scope.outletId)))
    .innerJoin(serviceInstances, and(eq(serviceInstances.organizationId, organizations.id), eq(serviceInstances.id, scope.serviceId)))
    .where(and(
      eq(organizations.id, scope.orgId), eq(organizations.status, "active"),
      eq(outlets.status, "active"), eq(serviceInstances.status, "active"), eq(serviceInstances.serviceType, "cafe"),
    )).limit(1);
  return Boolean(row);
}

async function authorizedUser(db: IdentityDb, userId: string, scope: Scope) {
  if (!await activeCafeScope(db, scope)) return false;
  const [row] = await db.select({ id: roleAssignments.id }).from(roleAssignments)
    .innerJoin(memberships, and(eq(memberships.userId, roleAssignments.userId),
      eq(memberships.organizationId, roleAssignments.organizationId), eq(memberships.status, "active")))
    .where(and(
      eq(roleAssignments.userId, userId), eq(roleAssignments.organizationId, scope.orgId),
      inArray(roleAssignments.role, roles), isNull(roleAssignments.revokedAt),
      or(isNull(roleAssignments.outletId), eq(roleAssignments.outletId, scope.outletId)),
      or(isNull(roleAssignments.serviceInstanceId), eq(roleAssignments.serviceInstanceId, scope.serviceId)),
    )).limit(1);
  return Boolean(row);
}

async function trustedPublisher(key: string | undefined, credential: string, scope: Scope): Promise<boolean> {
  if (!key || key.length < 32 || !/^[A-Za-z0-9_-]{43}$/.test(credential)) return false;
  const material = await crypto.subtle.importKey("raw", utf8.encode(key), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
  const signature = Uint8Array.from(atob(credential.replace(/-/g, "+").replace(/_/g, "/")), char => char.charCodeAt(0));
  return crypto.subtle.verify("HMAC", material, signature, utf8.encode(`tampiloka-order:${scope.orgId}:${scope.outletId}:${scope.serviceId}`));
}

async function noticeId(input: z.infer<typeof publisherInput>) {
  const hash = await crypto.subtle.digest("SHA-256", utf8.encode(`${input.orgId}:${input.outletId}:${input.serviceId}:${input.orderId}`));
  return Array.from(new Uint8Array(hash), byte => byte.toString(16).padStart(2, "0")).join("");
}

export async function drainNativeDeliveries(db: IdentityDb, options: NativeDeliveryOptions) {
  const providers: NativeProvider[] = [];
  if (options.fcm) providers.push("fcm");
  if (options.apns && options.apnsTransport) providers.push("apns");
  if (providers.length === 0) return;
  const now = Date.now();
  const jobs = await db.select({
    job: nativePushDeliveries, device: nativePushDevices, notice: nativeOrderNotices,
  }).from(nativePushDeliveries)
    .innerJoin(nativePushDevices, eq(nativePushDevices.installationId, nativePushDeliveries.installationId))
    .innerJoin(nativeOrderNotices, eq(nativeOrderNotices.eventId, nativePushDeliveries.eventId))
    .where(and(
      isNull(nativePushDeliveries.doneAt), lte(nativePushDeliveries.availableAt, now),
      gt(nativePushDevices.expiresAt, now), gt(nativeOrderNotices.createdAt, now - noticeLifetime),
      inArray(nativePushDevices.provider, providers),
    )).orderBy(asc(nativePushDeliveries.availableAt)).limit(8);

  // Two provider calls at a time. The lease prevents overlapping Worker runs from claiming the same job.
  for (let index = 0; index < jobs.length; index += 2) {
    await Promise.all(jobs.slice(index, index + 2).map(async ({ job, device, notice }) => {
      const [claim] = await db.update(nativePushDeliveries)
        .set({ availableAt: now + 30_000, attempts: job.attempts + 1 })
        .where(and(eq(nativePushDeliveries.id, job.id), isNull(nativePushDeliveries.doneAt),
          eq(nativePushDeliveries.attempts, job.attempts), lte(nativePushDeliveries.availableAt, now)))
        .returning({ id: nativePushDeliveries.id });
      if (!claim) return;
      const sameScope = device.orgId === notice.orgId && device.outletId === notice.outletId && device.serviceId === notice.serviceId;
      const result = sameScope && await authorizedUser(db, device.userId, device)
        ? await deliverNativeNotice(options, device.provider, device.token, { ...noticeText, eventId: job.eventId })
        : "skipped";
      if (result === "invalid") {
        await db.delete(nativePushDevices).where(and(eq(nativePushDevices.installationId, device.installationId), eq(nativePushDevices.token, device.token)));
      } else if (result !== "retry" || job.attempts >= 3) {
        await db.update(nativePushDeliveries).set({ doneAt: Date.now() }).where(eq(nativePushDeliveries.id, job.id));
      }
    }));
  }
}

export async function sweepNativeDeliveries(db: IdentityDb, options: NativeDeliveryOptions) {
  await drainNativeDeliveries(db, options);
  await db.delete(nativeOrderNotices).where(lt(nativeOrderNotices.createdAt, Date.now() - 24 * 60 * 60_000));
  await db.delete(nativePushDevices).where(lt(nativePushDevices.expiresAt, Date.now()));
}

export function createNativeDeliveryRoutes(
  db: IdentityDb, options: NativeDeliveryOptions, authenticate: (request: Request) => Promise<string | null>,
) {
  const routes = new Hono();
  routes.onError((_error, context) => {
    console.error("NATIVE_DELIVERY_UNAVAILABLE");
    return context.json({ error: "NATIVE_DELIVERY_UNAVAILABLE" }, 503);
  });
  routes.use("*", async (c, next) => {
    c.header("Cache-Control", "no-store");
    await next();
  });

  routes.post("/devices", bodyLimit({ maxSize: 6_144 }), async (c) => {
    const userId = await authenticate(c.req.raw);
    if (!userId) return c.json({ error: "UNAUTHORIZED" }, 401);
    const parsed = registrationInput.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) return c.json({ error: "VALIDATION_ERROR" }, 400);
    const data = parsed.data;
    if ((data.provider === "fcm" && !options.fcm) || (data.provider === "apns" && !options.apnsRegistration && !(options.apns && options.apnsTransport))) {
      return c.json({ error: "PUSH_PROVIDER_UNAVAILABLE" }, 503);
    }
    if (data.provider === "apns" && !/^[0-9a-f]+$/i.test(data.token)) {
      return c.json({ error: "VALIDATION_ERROR" }, 400);
    }
    if (!await authorizedUser(db, userId, data)) return c.json({ error: "FORBIDDEN" }, 403);
    const expiresAt = Date.now() + installationLifetime;
    await db.transaction(async (tx) => {
      await tx.delete(nativePushDevices).where(and(eq(nativePushDevices.token, data.token), ne(nativePushDevices.installationId, data.installationId)));
      const [previous] = await tx.select().from(nativePushDevices).where(eq(nativePushDevices.installationId, data.installationId));
      if (previous && (previous.userId !== userId || previous.orgId !== data.orgId ||
          previous.outletId !== data.outletId || previous.serviceId !== data.serviceId)) {
        await tx.delete(nativePushDeliveries).where(eq(nativePushDeliveries.installationId, data.installationId));
      }
      const record = { ...data, userId, expiresAt };
      await tx.insert(nativePushDevices).values(record).onConflictDoUpdate({ target: nativePushDevices.installationId, set: record });
    });
    return c.json({ registered: true, expiresAt }, 201);
  });

  routes.delete("/devices/:installationId", async (c) => {
    const userId = await authenticate(c.req.raw);
    if (!userId) return c.json({ error: "UNAUTHORIZED" }, 401);
    const id = z.string().uuid().safeParse(c.req.param("installationId"));
    if (!id.success) return c.json({ error: "VALIDATION_ERROR" }, 400);
    await db.delete(nativePushDevices).where(and(eq(nativePushDevices.installationId, id.data), eq(nativePushDevices.userId, userId)));
    return c.body(null, 204);
  });

  routes.get("/orders", async (c) => {
    const userId = await authenticate(c.req.raw);
    if (!userId) return c.json({ error: "UNAUTHORIZED" }, 401);
    const scope = scopeInput.safeParse(c.req.query());
    const after = c.req.query("after");
    if (!scope.success || (after !== undefined && (!/^\d{1,15}$/.test(after) || !Number.isSafeInteger(Number(after))))) {
      return c.json({ error: "VALIDATION_ERROR" }, 400);
    }
    if (!await authorizedUser(db, userId, scope.data)) return c.json({ error: "FORBIDDEN" }, 403);
    if (after === undefined) {
      const [latest] = await db.select({ cursor: nativeOrderNotices.cursor }).from(nativeOrderNotices)
        .where(scoped(nativeOrderNotices, scope.data)).orderBy(desc(nativeOrderNotices.cursor)).limit(1);
      return c.json({ cursor: latest?.cursor ?? 0, notices: [] });
    }
    const records = await db.select({ cursor: nativeOrderNotices.cursor, eventId: nativeOrderNotices.eventId })
      .from(nativeOrderNotices).where(and(scoped(nativeOrderNotices, scope.data),
        gt(nativeOrderNotices.cursor, Number(after)), gt(nativeOrderNotices.createdAt, Date.now() - noticeLifetime)))
      .orderBy(asc(nativeOrderNotices.cursor)).limit(20);
    return c.json({
      cursor: records.at(-1)?.cursor ?? Number(after),
      notices: records.map(record => ({ ...record, ...noticeText })),
    });
  });

  routes.post("/orders", bodyLimit({ maxSize: 2_048 }), async (c) => {
    if (!options.publisherKey) return c.json({ error: "PUSH_PUBLISHING_UNAVAILABLE" }, 503);
    const input = publisherInput.safeParse(await c.req.json().catch(() => null));
    if (!input.success) return c.json({ error: "VALIDATION_ERROR" }, 400);
    if (!await trustedPublisher(options.publisherKey, c.req.header("x-tampiloka-push-key") ?? "", input.data)) {
      return c.json({ error: "UNAUTHORIZED" }, 401);
    }
    if (!await activeCafeScope(db, input.data)) return c.json({ error: "FORBIDDEN" }, 403);
    const eventId = await noticeId(input.data);
    const { orgId, outletId, serviceId } = input.data;
    await db.transaction(async (tx) => {
      const now = Date.now();
      const [created] = await tx.insert(nativeOrderNotices).values({ eventId, orgId, outletId, serviceId, createdAt: now })
        .onConflictDoNothing().returning({ cursor: nativeOrderNotices.cursor });
      if (!created) return;
      const devices = await tx.select({ installationId: nativePushDevices.installationId }).from(nativePushDevices)
        .where(and(scoped(nativePushDevices, input.data), gt(nativePushDevices.expiresAt, now)));
      for (let index = 0; index < devices.length; index += 100) {
        await tx.insert(nativePushDeliveries).values(devices.slice(index, index + 100).map(({ installationId }) => ({
          id: crypto.randomUUID(), eventId, installationId, availableAt: now,
        })));
      }
    });
    return c.json({ eventId, queued: true }, 202);
  });
  return routes;
}
