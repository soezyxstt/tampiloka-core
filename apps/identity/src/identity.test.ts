import { describe, expect, it } from "vitest";
import { createIdentityApp } from "./app.js";
import { createIdentityAuth } from "./auth.js";
import { bootstrapIdentitySchema } from "./db/bootstrap.js";
import { createIdentityDb } from "./db/index.js";

async function createTestHarness() {
  const { client, db } = createIdentityDb({ url: ":memory:" });
  await bootstrapIdentitySchema(client);

  const auth = createIdentityAuth({
    db,
    secret: "test-secret-key-for-tampiloka-identity-at-least-32-chars",
    baseURL: "http://identity.test",
  });

  const app = createIdentityApp({
    db,
    auth,
    introspectionApiKey: "test-introspect-key",
  });

  return { app, client };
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

describe("tampiloka-identity end-to-end flow", () => {
  it("supports signup, workspaces, invitations, scoped outlet roles, and instant revocation", async () => {
    const { app, client } = await createTestHarness();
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

      // 2. Owner signs up and creates Gula Padi + 2 outlets + Cafe service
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

      // 3. Owner invites Budi as cashier for Garut outlet only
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
            role: "cashier",
          }),
        },
      );
      expect(invRes.status).toBe(201);
      const inv = (await invRes.json()) as { token: string };

      // 4. Budi signs up -> before accepting, sees no_business with 1 pending invitation
      const budi = await signUp(
        app,
        "Budi Kasir",
        "budi@gulapadi.test",
        "SuperSecure123!",
      );

      const beforeWsRes = await app.request(
        "http://identity.test/v1/me/workspaces",
        { headers: { cookie: budi.cookie } },
      );
      expect(beforeWsRes.status).toBe(200);
      const beforeWs = (await beforeWsRes.json()) as {
        pendingInvitationCount: number;
        recommendedDestination: { action: string };
      };
      expect(beforeWs.pendingInvitationCount).toBe(1);
      expect(beforeWs.recommendedDestination.action).toBe("no_business");

      // 5. Budi accepts invitation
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

      // 6. Budi's workspace now opens Gula Padi Garut directly
      const afterWsRes = await app.request(
        "http://identity.test/v1/me/workspaces?returnTo=https://gulapadi.tampiloka.site/kasir",
        { headers: { cookie: budi.cookie } },
      );
      expect(afterWsRes.status).toBe(200);
      const afterWs = (await afterWsRes.json()) as {
        recommendedDestination: { action: string; url?: string };
      };
      expect(afterWs.recommendedDestination.action).toBe("redirect_return_to");
      expect(afterWs.recommendedDestination.url).toBe(
        "https://gulapadi.tampiloka.site/kasir",
      );

      // 7. Introspect: allowed in Garut, denied in Bandung
      const allowGarut = await app.request(
        "http://identity.test/v1/access/introspect",
        {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "x-tampiloka-introspect-key": "test-introspect-key",
          },
          body: JSON.stringify({
            userId: budi.user.id,
            organizationId: org.id,
            outletId: garut.id,
            allowedRoles: ["cashier", "manager", "owner"],
          }),
        },
      );
      expect(allowGarut.status).toBe(200);
      expect(((await allowGarut.json()) as { active: boolean }).active).toBe(
        true,
      );

      const denyBandung = await app.request(
        "http://identity.test/v1/access/introspect",
        {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "x-tampiloka-introspect-key": "test-introspect-key",
          },
          body: JSON.stringify({
            userId: budi.user.id,
            organizationId: org.id,
            outletId: bandung.id,
            allowedRoles: ["cashier", "manager", "owner"],
          }),
        },
      );
      expect(((await denyBandung.json()) as { active: boolean }).active).toBe(
        false,
      );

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
            "x-tampiloka-introspect-key": "test-introspect-key",
          },
          body: JSON.stringify({
            userId: budi.user.id,
            organizationId: org.id,
            outletId: garut.id,
            allowedRoles: ["cashier", "manager", "owner"],
          }),
        },
      );
      expect(((await afterRevoke.json()) as { active: boolean }).active).toBe(
        false,
      );

      // 9. Privilege escalation & cross-outlet boundary test:
      // Owner assigns Citra as manager ONLY for Garut outlet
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

      // Citra CANNOT invite an owner (privilege escalation -> 403)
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

      // Citra CANNOT invite a cashier to Bandung (cross-outlet -> 403)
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

      // Citra CAN invite a cashier to Garut (201)
      const validInviteRes = await app.request(
        `http://identity.test/v1/organizations/${org.id}/invitations`,
        {
          method: "POST",
          headers: {
            "content-type": "application/json",
            cookie: citra.cookie,
          },
          body: JSON.stringify({
            email: "garut-kasir@gulapadi.test",
            outletId: garut.id,
            role: "cashier",
          }),
        },
      );
      expect(validInviteRes.status).toBe(201);
    } finally {
      client.close();
    }
  });
});
