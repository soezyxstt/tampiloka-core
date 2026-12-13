import { rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { eq } from "drizzle-orm";
import { createIdentityApp } from "./app.js";
import { createIdentityAuth } from "./auth.js";
import { bootstrapIdentitySchema } from "./db/bootstrap.js";
import { createIdentityDb } from "./db/index.js";
import {
  memberships,
  organizations as orgTable,
  user as userTable,
} from "./db/schema.js";

async function createTestHarness() {
  const dbPath = join(
    tmpdir(),
    `tampiloka-identity-test-${crypto.randomUUID()}.db`,
  );
  const { client, db } = createIdentityDb({ url: `file:${dbPath}` });
  await bootstrapIdentitySchema(client);

  const auth = createIdentityAuth({
    db,
    secret: "test-secret-key-for-tampiloka-identity-at-least-32-chars",
    baseURL: "http://identity.test",
  });

  const app = createIdentityApp({
    db,
    auth,
    issuer: "http://identity.test",
    introspectionApiKey: "test-introspect-key-at-least-32-chars",
    requireVerifiedEmailForInvites: true,
  });

  return {
    app,
    db,
    cleanup() {
      client.close();
      rmSync(dbPath, { force: true });
    },
  };
}

function extractCookie(res: Response): string {
  const raw = res.headers.get("set-cookie");
  if (!raw) throw new Error("Expected set-cookie header");
  return raw
    .split(/,(?=\s*[^;=]+=[^;]+)/)
    .map((part) => part.split(";")[0]!.trim())
    .join("; ");
}

async function signUp(
  app: ReturnType<typeof createIdentityApp>,
  name: string,
  email: string,
  password: string,
) {
  const res = await app.request("http://identity.test/api/auth/sign-up/email", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ name, email, password }),
  });
  expect(res.status).toBe(200);
  const body = (await res.json()) as { user: { id: string; email: string } };
  return { user: body.user, cookie: extractCookie(res) };
}

describe("tampiloka-identity real E2E & security enforcement", () => {
  it("enforces trusted service origins, verified-email invites, outlet filtering, non-escalation, and instant revocation", async () => {
    const { app, db, cleanup } = await createTestHarness();
    try {
      // 1. Health & JWKS
      const healthRes = await app.request("http://identity.test/health");
      expect(healthRes.status).toBe(200);

      const jwksRes = await app.request(
        "http://identity.test/.well-known/jwks.json",
      );
      expect(jwksRes.status).toBe(200);
      const jwksBody = (await jwksRes.json()) as { keys: unknown[] };
      expect(Array.isArray(jwksBody.keys)).toBe(true);

      // 2. Owner signs up and creates Gula Padi + 2 outlets
      const owner = await signUp(
        app,
        "Andi Owner",
        "andi@gulapadi.test",
        "SuperSecure123!",
      );

      const orgRes = await app.request(
        "http://identity.test/v1/organizations",
        {
          method: "POST",
          headers: {
            "content-type": "application/json",
            cookie: owner.cookie,
          },
          body: JSON.stringify({ name: "Gula Padi", slug: "gulapadi" }),
        },
      );
      expect(orgRes.status).toBe(201);
      const org = (await orgRes.json()) as { id: string };

      const garutRes = await app.request(
        `http://identity.test/v1/organizations/${org.id}/outlets`,
        {
          method: "POST",
          headers: {
            "content-type": "application/json",
            cookie: owner.cookie,
          },
          body: JSON.stringify({ name: "Garut", slug: "garut" }),
        },
      );
      expect(garutRes.status).toBe(201);
      const garut = (await garutRes.json()) as { id: string };

      const bandungRes = await app.request(
        `http://identity.test/v1/organizations/${org.id}/outlets`,
        {
          method: "POST",
          headers: {
            "content-type": "application/json",
            cookie: owner.cookie,
          },
          body: JSON.stringify({ name: "Bandung", slug: "bandung" }),
        },
      );
      expect(bandungRes.status).toBe(201);
      const bandung = (await bandungRes.json()) as { id: string };

      // 3. Untrusted service URL MUST be rejected (prevents Bearer token exfiltration)
      const evilSvcRes = await app.request(
        `http://identity.test/v1/organizations/${org.id}/services`,
        {
          method: "POST",
          headers: {
            "content-type": "application/json",
            cookie: owner.cookie,
          },
          body: JSON.stringify({
            serviceType: "cafe",
            label: "Evil Proxy",
            baseUrl: "https://evil.attacker.example",
          }),
        },
      );
      expect(evilSvcRes.status).toBe(400);

      // Trusted *.tampiloka.site service URL succeeds
      const svcRes = await app.request(
        `http://identity.test/v1/organizations/${org.id}/services`,
        {
          method: "POST",
          headers: {
            "content-type": "application/json",
            cookie: owner.cookie,
          },
          body: JSON.stringify({
            serviceType: "cafe",
            label: "Cafe POS",
            baseUrl: "https://gulapadi.tampiloka.site",
          }),
        },
      );
      expect(svcRes.status).toBe(201);
      const svc = (await svcRes.json()) as { id: string };

      // 4. Owner invites Budi as cashier for Garut outlet + Cafe service
      const invRes = await app.request(
        `http://identity.test/v1/organizations/${org.id}/invitations`,
        {
          method: "POST",
          headers: {
            "content-type": "application/json",
            cookie: owner.cookie,
          },
          body: JSON.stringify({
            email: "budi@gulapadi.test",
            outletId: garut.id,
            serviceInstanceId: svc.id,
            role: "cashier",
          }),
        },
      );
      expect(invRes.status).toBe(201);
      const inv = (await invRes.json()) as { token: string };

      // 5. Budi signs up -> unverified email CANNOT accept invitation (403)
      const budi = await signUp(
        app,
        "Budi Kasir",
        "budi@gulapadi.test",
        "SuperSecure123!",
      );

      const unverifiedAccept = await app.request(
        `http://identity.test/v1/invitations/${inv.token}/accept`,
        {
          method: "POST",
          headers: { cookie: budi.cookie },
        },
      );
      expect(unverifiedAccept.status).toBe(403);

      // Mark Budi's email verified -> accept succeeds atomically
      await db
        .update(userTable)
        .set({ emailVerified: true })
        .where(eq(userTable.id, budi.user.id));

      const acceptRes = await app.request(
        `http://identity.test/v1/invitations/${inv.token}/accept`,
        {
          method: "POST",
          headers: { cookie: budi.cookie },
        },
      );
      expect(acceptRes.status).toBe(200);
      const accepted = (await acceptRes.json()) as {
        roleAssignmentId: string;
      };

      // Replay of same invitation token MUST fail (404)
      const replayRes = await app.request(
        `http://identity.test/v1/invitations/${inv.token}/accept`,
        {
          method: "POST",
          headers: { cookie: budi.cookie },
        },
      );
      expect(replayRes.status).toBe(404);

      // 6. A session JWT is insufficient for Bearer access even without a portal callback.
      const jwtRes = await app.request(
        "http://identity.test/api/auth/token",
        { headers: { cookie: budi.cookie } },
      );
      expect(jwtRes.status).toBe(200);
      const { token: budiJwt } = (await jwtRes.json()) as { token: string };
      expect(budiJwt.split(".")).toHaveLength(3);

      const bearerWsRes = await app.request(
        "http://identity.test/v1/me/workspaces?returnTo=https://gulapadi.tampiloka.site/kasir",
        { headers: { authorization: `Bearer ${budiJwt}` } },
      );
      expect(bearerWsRes.status).toBe(401);

      const workspacesResponse = await app.request(
        "http://identity.test/v1/me/workspaces?returnTo=https://gulapadi.tampiloka.site/kasir",
        { headers: { cookie: budi.cookie } },
      );
      expect(workspacesResponse.status).toBe(200);
      const workspaceData = (await workspacesResponse.json()) as {
        workspaces: Array<{ outlets: Array<{ id: string }> }>;
        recommendedDestination: { action: string; url?: string };
      };
      // Outlet filtering: Budi ONLY sees Garut, NEVER Bandung!
      expect(workspaceData.workspaces[0]!.outlets.map((o) => o.id)).toEqual([
        garut.id,
      ]);
      expect(workspaceData.recommendedDestination.action).toBe("redirect_return_to");

      // 7. Introspect: allowed for Garut + Cafe service, denied for Bandung or wrong service
      const allowGarut = await app.request(
        "http://identity.test/v1/access/introspect",
        {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "x-tampiloka-introspect-key": "test-introspect-key-at-least-32-chars",
          },
          body: JSON.stringify({
            userId: budi.user.id,
            organizationId: org.id,
            outletId: garut.id,
            serviceInstanceId: svc.id,
            allowedRoles: ["cashier", "manager", "owner"],
          }),
        },
      );
      expect(((await allowGarut.json()) as { active: boolean }).active).toBe(
        true,
      );

      const denyWrongService = await app.request(
        "http://identity.test/v1/access/introspect",
        {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "x-tampiloka-introspect-key": "test-introspect-key-at-least-32-chars",
          },
          body: JSON.stringify({
            userId: budi.user.id,
            organizationId: org.id,
            outletId: garut.id,
            serviceInstanceId: "svc_other",
            allowedRoles: ["cashier", "manager", "owner"],
          }),
        },
      );
      expect(
        ((await denyWrongService.json()) as { active: boolean }).active,
      ).toBe(false);

      // 8. Owner revokes Budi's role -> introspection immediately denies Garut
      const revokeRes = await app.request(
        `http://identity.test/v1/role-assignments/${accepted.roleAssignmentId}`,
        {
          method: "DELETE",
          headers: { cookie: owner.cookie },
        },
      );
      expect(revokeRes.status).toBe(200);

      const afterRevoke = await app.request(
        "http://identity.test/v1/access/introspect",
        {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "x-tampiloka-introspect-key": "test-introspect-key-at-least-32-chars",
          },
          body: JSON.stringify({
            userId: budi.user.id,
            organizationId: org.id,
            outletId: garut.id,
            serviceInstanceId: svc.id,
            allowedRoles: ["cashier", "manager", "owner"],
          }),
        },
      );
      expect(((await afterRevoke.json()) as { active: boolean }).active).toBe(
        false,
      );

      // 9. Privilege escalation & cross-outlet boundary test
      const citra = await signUp(
        app,
        "Citra Manager",
        "citra@gulapadi.test",
        "SuperSecure123!",
      );
      const grantMgrRes = await app.request(
        `http://identity.test/v1/organizations/${org.id}/role-assignments`,
        {
          method: "POST",
          headers: {
            "content-type": "application/json",
            cookie: owner.cookie,
          },
          body: JSON.stringify({
            userId: citra.user.id,
            outletId: garut.id,
            role: "manager",
          }),
        },
      );
      expect(grantMgrRes.status).toBe(201);

      const escalateRes = await app.request(
        `http://identity.test/v1/organizations/${org.id}/invitations`,
        {
          method: "POST",
          headers: {
            "content-type": "application/json",
            cookie: citra.cookie,
          },
          body: JSON.stringify({
            email: "evil@gulapadi.test",
            outletId: garut.id,
            role: "owner",
          }),
        },
      );
      expect(escalateRes.status).toBe(403);

      const crossOutletRes = await app.request(
        `http://identity.test/v1/organizations/${org.id}/invitations`,
        {
          method: "POST",
          headers: {
            "content-type": "application/json",
            cookie: citra.cookie,
          },
          body: JSON.stringify({
            email: "bandung@gulapadi.test",
            outletId: bandung.id,
            role: "cashier",
          }),
        },
      );
      expect(crossOutletRes.status).toBe(403);

      // 10. Suspended organization immediately fails introspection even for owner
      await db
        .update(orgTable)
        .set({ status: "suspended" })
        .where(eq(orgTable.id, org.id));

      const suspendedIntrospect = await app.request(
        "http://identity.test/v1/access/introspect",
        {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "x-tampiloka-introspect-key": "test-introspect-key-at-least-32-chars",
          },
          body: JSON.stringify({
            userId: owner.user.id,
            organizationId: org.id,
            outletId: garut.id,
            serviceInstanceId: svc.id,
            allowedRoles: ["owner"],
          }),
        },
      );
      expect(await suspendedIntrospect.json()).toMatchObject({
        active: false,
        reason: "organization_inactive",
      });
    } finally {
      cleanup();
    }
  });

  it("excludes suspended membership and organization roles while keeping active tenant access", async () => {
    const { app, db, cleanup } = await createTestHarness();
    try {
      const owner = await signUp(app, "Tenant Owner", "owner@tenants.test", "sample-password-1234");
      const session = { cookie: owner.cookie };
      const post = (path: string, body: object) => app.request(`http://identity.test${path}`, {
        method: "POST",
        headers: { ...session, "content-type": "application/json" },
        body: JSON.stringify(body),
      });
      const createOrganization = async (slug: string) => {
        const response = await post("/v1/organizations", { name: slug, slug });
        expect(response.status).toBe(201);
        return (await response.json() as { id: string }).id;
      };
      const suspended = await createOrganization("suspended-membership");
      const active = await createOrganization("active-membership");
      await db.update(memberships).set({ status: "suspended" })
        .where(eq(memberships.organizationId, suspended));

      const outletsRoute = (org: string) => `/v1/organizations/${org}/outlets`;
      const outlet = { name: "Main Outlet", slug: "main", timezone: "Asia/Jakarta" };
      const workspaces = async () => {
        const response = await app.request("http://identity.test/v1/me/workspaces", { headers: session });
        expect(response.status).toBe(200);
        const body = await response.json() as { workspaces: { organization: { id: string } }[] };
        return body.workspaces.map(({ organization }) => organization.id);
      };
      expect(await workspaces()).toEqual([active]);
      expect((await post(outletsRoute(suspended), outlet)).status).toBe(403);
      expect((await post(outletsRoute(active), outlet)).status).toBe(201);

      await db.update(orgTable).set({ status: "suspended" }).where(eq(orgTable.id, active));
      expect(await workspaces()).toEqual([]);
      expect((await post(outletsRoute(active), { ...outlet, slug: "another" })).status).toBe(403);
    } finally {
      cleanup();
    }
  });
});
