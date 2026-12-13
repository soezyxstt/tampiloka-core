import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { and, eq, isNull } from "drizzle-orm";
import { expect, it } from "vitest";
import { createIdentityApp } from "./app.js";
import { createIdentityAuth } from "./auth.js";
import { bootstrapIdentitySchema } from "./db/bootstrap.js";
import { createIdentityDb } from "./db/index.js";
import { internalAdminGrants, invitations, memberships, roleAssignments, user, workspaceFeedbackScreenshots } from "./db/schema.js";
import worker from "./worker.js";

const origin = "http://identity.test";
const consoleOrigin = "http://console.test";
const png = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAusB9Y9oLr8AAAAASUVORK5CYII=";

async function expectJson<T>(response: Response, status: number): Promise<T> {
  expect(response.status, await response.clone().text()).toBe(status);
  return response.json() as Promise<T>;
}

it("isolates internal capabilities and manages directory, staff, entitlements and private feedback on Identity", async () => {
  const directory = await mkdtemp(join(tmpdir(), "tampiloka-admin-test-"));
  const databaseUrl = `file:${join(directory, "identity.db")}`;
  const { client, db } = createIdentityDb({ url: databaseUrl });
  try {
    await bootstrapIdentitySchema(client);
    await bootstrapIdentitySchema(client);
    const auth = createIdentityAuth({
      db, baseURL: origin, secret: "integration-test-identity-admin-key-32-bytes",
      trustedOrigins: [consoleOrigin],
    });
    const app = createIdentityApp({
      db, auth, trustedOrigins: [consoleOrigin], introspectionApiKey: "integration-introspect-key-at-least-32-chars",
    });
    function request(
      method: string,
      path: string,
      cookie: string | null,
      data?: unknown,
      requestOrigin = consoleOrigin,
      headers: Record<string, string> = {},
    ) {
      return app.request(`${origin}${path}`, {
        method, body: data === undefined ? undefined : JSON.stringify(data),
        headers: {
          origin: requestOrigin,
          ...(cookie ? { cookie } : {}),
          ...(data === undefined ? {} : { "content-type": "application/json" }),
          ...headers,
        },
      });
    }
    async function verifiedUser(name: string) {
      const response = await request("POST", "/api/auth/sign-up/email", null, {
        name, email: `${name}@example.test`, password: "Local-test-password123!",
      });
      const result = await expectJson<{ user: { id: string } }>(response, 200);
      const cookie = response.headers.getSetCookie().map((value) => value.split(";")[0]).join("; ");
      await db.update(user).set({ emailVerified: true }).where(eq(user.id, result.user.id));
      return { id: result.user.id, cookie };
    }
    const operator = await verifiedUser("operator");
    const support = await verifiedUser("support");
    const owner = await verifiedUser("owner");
    const outsider = await verifiedUser("outsider");
    await db.insert(internalAdminGrants).values([
      ...["directory", "staff", "entitlements", "feedback"].map((capability) => ({ userId: operator.id, capability })),
      { userId: support.id, capability: "feedback" },
    ]);

    const admin = "/v1/admin/organizations";
    expect((await request("GET", "/v1/admin/access", null)).status).toBe(401);
    expect((await request("GET", "/v1/admin/access", owner.cookie)).status).toBe(403);
    expect((await request("POST", admin, support.cookie, { name: "Denied", slug: "denied" })).status).toBe(403);
    expect((await request("POST", admin, operator.cookie, { name: "Denied", slug: "denied" }, "http://bad.test")).status).toBe(403);
    const { organization: org } = await expectJson<{ organization: { id: string } }>(
      await request("POST", admin, operator.cookie, { name: "Studio One", slug: "studio-one" }), 201,
    );
    const { organization: other } = await expectJson<{ organization: { id: string } }>(
      await request("POST", admin, operator.cookie, { name: "Studio Two", slug: "studio-two" }), 201,
    );
    expect((await request("POST", admin, operator.cookie, { name: "Duplicate", slug: "studio-one" })).status).toBe(409);

    const orgPath = `${admin}/${org.id}`;
    const { outlet } = await expectJson<{ outlet: { id: string } }>(
      await request("POST", `${orgPath}/outlets`, operator.cookie, { name: "Garut", slug: "garut" }), 201,
    );
    const geofence = { latitude: -7.2, longitude: 107.9, radiusMeters: 100 };
    expect((await request("PUT", `${orgPath}/outlets/${outlet.id}/geofence`, operator.cookie, geofence)).status).toBe(200);
    expect((await request("PUT", `${orgPath}/outlets/${outlet.id}/geofence`, operator.cookie, { ...geofence, latitude: 180 })).status).toBe(400);
    expect((await app.request(`${origin}${orgPath}/outlets/${outlet.id}/geofence`, {
      method: "PUT", headers: { cookie: operator.cookie, origin: consoleOrigin }, body: "{",
    })).status).toBe(400);
    expect((await request("PUT", `${admin}/${other.id}/outlets/${outlet.id}/geofence`, operator.cookie, null)).status).toBe(404);
    expect((await request("GET", `${orgPath}/resources`, support.cookie)).status).toBe(403);

    const baseUrl = "https://cafe.tampiloka.site";
    const serviceInput = { label: "Cafe", serviceType: "cafe", baseUrl };
    expect((await request("POST", `${orgPath}/services`, operator.cookie, { ...serviceInput, baseUrl: "https://other.test" })).status).toBe(400);
    const { service } = await expectJson<{ service: { id: string } }>(
      await request("POST", `${orgPath}/services`, operator.cookie, serviceInput), 201,
    );
    const otherPath = `${admin}/${other.id}`;
    expect((await request("POST", `${otherPath}/services`, operator.cookie, {
      ...serviceInput, baseUrl: "https://CAFE.tampiloka.site/menu",
    })).status).toBe(409);
    const { service: second } = await expectJson<{ service: { id: string } }>(await request(
      "POST", `${otherPath}/services`, operator.cookie, { ...serviceInput, baseUrl: "https://other.tampiloka.site" },
    ), 201);
    expect((await request("PATCH", `${otherPath}/services/${second.id}`, operator.cookie, {
      baseUrl: "https://cafe.tampiloka.site/another",
    })).status).toBe(409);
    expect((await request("POST", `${otherPath}/services/${second.id}/domains`, operator.cookie, {
      hostname: "cafe.tampiloka.site",
    })).status).toBe(409);
    const domainPath = `${orgPath}/services/${service.id}/domains`;
    expect((await request("POST", domainPath, operator.cookie, { hostname: "CUSTOM.TAMPILOKA.SITE" })).status).toBe(201);
    expect((await request("POST", domainPath, operator.cookie, { hostname: "custom.tampiloka.site" })).status).toBe(409);
    expect((await request("POST", `${otherPath}/services`, operator.cookie, {
      ...serviceInput, baseUrl: "https://custom.tampiloka.site",
    })).status).toBe(409);
    const resources = await expectJson<{ services: { baseUrl: string }[] }>(
      await request("GET", `${orgPath}/resources`, operator.cookie), 200,
    );
    expect(resources.services[0]?.baseUrl).toBe(baseUrl);

    expect((await request("POST", `${admin}/${other.id}/invitations`, operator.cookie, {
      email: "owner@example.test", role: "owner", outletId: outlet.id,
    })).status).toBe(400);
    const { invitation } = await expectJson<{ invitation: { token: string } }>(
      await request("POST", `${orgPath}/invitations`, operator.cookie, { email: "owner@example.test", role: "owner" }), 201,
    );
    const pending = await request("GET", `${orgPath}/staff`, operator.cookie);
    expect(pending.status).toBe(200);
    expect(await pending.text()).not.toContain(invitation.token);
    expect((await request("POST", `/v1/invitations/${invitation.token}/accept`, outsider.cookie)).status).toBe(403);
    const assignment = await expectJson<{ roleAssignmentId: string }>(
      await request("POST", `/v1/invitations/${invitation.token}/accept`, owner.cookie), 200,
    );
    expect((await request("DELETE", `${orgPath}/role-assignments/${assignment.roleAssignmentId}`, operator.cookie)).status).toBe(409);
    expect((await request("DELETE", `/v1/role-assignments/${assignment.roleAssignmentId}`, owner.cookie)).status).toBe(409);

    const matchingMember = and(eq(memberships.organizationId, org.id), eq(memberships.userId, owner.id));
    await db.update(memberships).set({ status: "suspended" }).where(matchingMember);
    const { invitation: suspendedInvite } = await expectJson<{ invitation: { id: string; token: string } }>(
      await request("POST", `${orgPath}/invitations`, operator.cookie, {
        email: "owner@example.test", role: "staff", outletId: outlet.id,
      }), 201,
    );
    const suspendedResult = await request("POST", `/v1/invitations/${suspendedInvite.token}/accept`, owner.cookie);
    expect(suspendedResult.status).toBe(403);
    expect(await suspendedResult.json()).toEqual({ error: "MEMBERSHIP_INACTIVE" });
    const [pendingInvite] = await db.select().from(invitations).where(eq(invitations.id, suspendedInvite.id));
    expect(pendingInvite?.acceptedAt).toBeNull();
    const ownerRoles = await db.select({ id: roleAssignments.id }).from(roleAssignments).where(and(
      eq(roleAssignments.organizationId, org.id), eq(roleAssignments.userId, owner.id),
    ));
    expect(ownerRoles).toEqual([{ id: assignment.roleAssignmentId }]);
    await db.update(memberships).set({ status: "active" }).where(matchingMember);

    const entitlement = { code: "selfie-attendance", outletId: null, enabled: true };
    expect((await request("PUT", `${orgPath}/entitlements`, support.cookie, entitlement)).status).toBe(403);
    expect((await request("PUT", `${orgPath}/entitlements`, operator.cookie, entitlement)).status).toBe(200);
    async function introspect(userId: string) {
      return expectJson<{ active: boolean; entitlements?: string[]; geofence?: typeof geofence }>(
        await request("POST", "/v1/access/introspect", null, {
          organizationId: org.id, outletId: outlet.id, serviceInstanceId: service.id, userId,
        }, consoleOrigin, { "x-tampiloka-introspect-key": "integration-introspect-key-at-least-32-chars" }), 200,
      );
    }
    expect(await introspect(owner.id)).toMatchObject({ active: true, entitlements: ["selfie-attendance"], geofence });
    expect((await introspect(outsider.id)).geofence).toBeUndefined();
    expect((await request("PUT", `${orgPath}/entitlements`, operator.cookie, { ...entitlement, outletId: outlet.id, enabled: false })).status).toBe(200);
    expect((await introspect(owner.id)).entitlements).toEqual([]);

    const feedbackPath = `/v1/organizations/${org.id}/feedback`;
    const submission = {
      source: "desktop", message: "  The screen froze.  ", appVersion: "1.0.0",
      device: { os: "Linux", osVersion: "6.2", model: "Test" },
      screenshot: { mimeType: "image/png", dataBase64: png },
    };
    expect((await request("POST", feedbackPath, outsider.cookie, submission)).status).toBe(403);
    expect((await request("POST", feedbackPath, owner.cookie, { ...submission, screenshot: { mimeType: "image/jpeg", dataBase64: png } })).status).toBe(400);
    const receipt = await expectJson<{ id: string }>(await request("POST", feedbackPath, owner.cookie, submission), 201);
    const inbox = `${orgPath}/feedback`;
    const inboxResult = await request("GET", inbox, support.cookie);
    expect(inboxResult.status).toBe(200);
    const inboxText = await inboxResult.text();
    expect(inboxText).not.toContain(png);
    expect(JSON.parse(inboxText).feedback).toMatchObject([{
      source: "desktop", message: "The screen froze.", appVersion: "1.0.0",
      device: submission.device, screenshotAvailable: true,
    }]);
    const screenshotPath = `${inbox}/${receipt.id}/screenshot`;
    expect((await request("GET", screenshotPath, owner.cookie)).status).toBe(403);
    expect((await request("GET", `${admin}/${other.id}/feedback/${receipt.id}/screenshot`, support.cookie)).status).toBe(404);
    const download = await request("GET", screenshotPath, support.cookie);
    expect(download.status).toBe(200);
    expect(download.headers.get("cache-control")).toBe("no-store");
    expect(download.headers.get("content-disposition")).toContain("attachment");
    expect(Buffer.from(await download.arrayBuffer()).toString("base64")).toBe(png);
    expect((await request("PATCH", `${inbox}/${receipt.id}`, support.cookie, { resolved: true })).status).toBe(200);
    await db.update(workspaceFeedbackScreenshots).set({ expiresAt: "2000-01-01T00:00:00.000Z" });
    expect((await request("GET", screenshotPath, support.cookie)).status).toBe(404);
    const retained = await expectJson<{ id: string }>(
      await request("POST", feedbackPath, owner.cookie, { ...submission, message: "Keep this recent attachment." }), 201,
    );
    await worker.scheduled({ cron: "15 * * * *" }, {
      DATABASE_URL: databaseUrl,
      DATABASE_AUTH_TOKEN: "local-test-only",
      BETTER_AUTH_SECRET: "test-signature-key",
      BETTER_AUTH_URL: origin,
      PORTAL_REDIRECT_URI: "http://127.0.0.1:5175/auth/callback",
    });
    expect(await db.select({ feedbackId: workspaceFeedbackScreenshots.feedbackId }).from(workspaceFeedbackScreenshots))
      .toEqual([{ feedbackId: retained.id }]);

    const { invitation: secondOwnerInvite } = await expectJson<{ invitation: { token: string } }>(
      await request("POST", `${orgPath}/invitations`, operator.cookie, { email: "outsider@example.test", role: "owner" }), 201,
    );
    const secondOwner = await expectJson<{ roleAssignmentId: string }>(
      await request("POST", `/v1/invitations/${secondOwnerInvite.token}/accept`, outsider.cookie), 200,
    );
    const revocations = await Promise.all([
      request("DELETE", `/v1/role-assignments/${assignment.roleAssignmentId}`, owner.cookie),
      request("DELETE", `${orgPath}/role-assignments/${secondOwner.roleAssignmentId}`, operator.cookie),
    ]);
    expect(revocations.map((response) => response.status).sort()).toEqual([200, 409]);
    const remainingOwners = await db.select({ id: roleAssignments.id }).from(roleAssignments).where(and(
      eq(roleAssignments.organizationId, org.id), eq(roleAssignments.role, "owner"), isNull(roleAssignments.revokedAt),
    ));
    expect(remainingOwners).toHaveLength(1);

    await db.delete(internalAdminGrants).where(eq(internalAdminGrants.userId, operator.id));
    expect((await request("GET", "/v1/admin/access", operator.cookie)).status).toBe(403);
  } finally {
    client.close();
    await rm(directory, { recursive: true, force: true });
  }
});
