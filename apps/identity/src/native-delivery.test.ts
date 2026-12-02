import { createHmac } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { eq } from "drizzle-orm";
import { bootstrapIdentitySchema } from "./db/bootstrap.js";
import { createIdentityDb, type IdentityDb } from "./db/index.js";
import { memberships, nativeOrderNotices, nativePushDeliveries, organizations, outlets, roleAssignments, serviceInstances, user } from "./db/schema.js";
import { createNativeDeliveryRoutes } from "./native-delivery.js";

describe("native order delivery scope", () => {
  it("redacts credentials even when a thrown exception embeds them", async () => {
    const sensitive = "fixture-bearer-and-push-token";
    const logs = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      const endpoint = createNativeDeliveryRoutes({} as IdentityDb, {}, async () => {
        throw new Error(`Database debug message: ${sensitive}`);
      });
      const response = await endpoint.request("/devices", {
        method: "POST",
        headers: { authorization: `Bearer ${sensitive}` },
      });
      expect(response.status).toBe(503);
      expect(await response.json()).toEqual({ error: "NATIVE_DELIVERY_UNAVAILABLE" });
      expect(logs.mock.calls).toEqual([["NATIVE_DELIVERY_UNAVAILABLE"]]);
    } finally {
      logs.mockRestore();
    }
  });

  it("queues one notice, excludes other outlets, and revokes a reader immediately", async () => {
    const directory = await mkdtemp(join(tmpdir(), "tampiloka-notices-"));
    const { db, client } = createIdentityDb({ url: `file:${join(directory, "identity.db")}` });
    try {
      await bootstrapIdentitySchema(client);
      const created = new Date();
      const createdAt = created.toISOString();
      const orgId = "org_cafe";
      const serviceId = "svc_cafe";
      const outletId = "outlet_one";
      const scope = { orgId, serviceId, outletId };
      await db.insert(user).values({ id: "staff", name: "Staff", email: "staff@example.test", createdAt: created, updatedAt: created });
      await db.insert(organizations).values({ id: orgId, slug: "coffee", name: "Coffee", createdAt, updatedAt: createdAt });
      await db.insert(memberships).values({ id: "membership", organizationId: orgId, userId: "staff", createdAt });
      await db.insert(outlets).values([
        { id: outletId, organizationId: orgId, slug: "one", name: "One", createdAt },
        { id: "outlet_two", organizationId: orgId, slug: "two", name: "Two", createdAt },
      ]);
      await db.insert(serviceInstances).values({ id: serviceId, organizationId: orgId, label: "Cafe", serviceType: "cafe", baseUrl: "https://tenant.tampiloka.site", createdAt });
      await db.insert(roleAssignments).values({ id: "assignment", userId: "staff", organizationId: orgId,
        outletId, serviceInstanceId: serviceId, role: "kitchen", createdAt });

      const publisherKey = "local-test-only-key-is-32-characters";
      const key = createHmac("sha256", publisherKey).update(`tampiloka-order:${orgId}:${outletId}:${serviceId}`).digest("base64url");
      const app = createNativeDeliveryRoutes(db, { publisherKey, apnsRegistration: true }, async request =>
        request.headers.get("Authorization") === "Bearer staff" ? "staff" : null);
      const installationId = crypto.randomUUID();
      const authenticated = { Authorization: "Bearer staff", "Content-Type": "application/json" };

      const registration = { ...scope, installationId, provider: "apns", token: "ab".repeat(32) };
      expect((await app.request("/devices", { method: "POST", headers: authenticated,
        body: JSON.stringify({ ...registration, outletId: "outlet_two" }) })).status).toBe(403);
      expect((await app.request("/devices", { method: "POST", headers: authenticated,
        body: JSON.stringify(registration) })).status).toBe(201);

      const postOrder = (scopeOverride = scope) => app.request("/orders", {
        method: "POST", headers: { "x-tampiloka-push-key": key, "Content-Type": "application/json" },
        body: JSON.stringify({ ...scopeOverride, orderId: "order_123" }),
      });
      expect((await postOrder({ ...scope, outletId: "outlet_two" })).status).toBe(401);
      expect((await postOrder()).status).toBe(202);
      expect((await postOrder()).status).toBe(202);
      expect(await db.select().from(nativeOrderNotices)).toHaveLength(1);
      expect(await db.select().from(nativePushDeliveries)).toHaveLength(1);

      const url = `/orders?${new URLSearchParams({ ...scope, after: "0" })}`;
      expect((await app.request(url)).status).toBe(401);
      const feed = await app.request(url, { headers: authenticated });
      expect(feed.status).toBe(200);
      expect(await feed.json()).toMatchObject({ cursor: 1, notices: [{ title: "Tampiloka · Pesanan baru" }] });

      await db.update(roleAssignments).set({ revokedAt: createdAt }).where(eq(roleAssignments.id, "assignment"));
      expect((await app.request(url, { headers: authenticated })).status).toBe(403);
      expect((await app.request(`/devices/${installationId}`, { method: "DELETE", headers: authenticated })).status).toBe(204);
      expect(await db.select().from(nativePushDeliveries)).toHaveLength(0);
    } finally {
      client.close();
      await rm(directory, { recursive: true, force: true });
    }
  });
});
