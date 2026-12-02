import { and, eq, notExists, sql } from "drizzle-orm";
import type { IdentityDb } from "./index.js";
import { oauthClient, oauthClientResource, oauthResource } from "./schema.js";
import { isPortalReady, PORTAL_CLIENT_ID, PORTAL_SCOPES, type PortalConfig } from "../portal.js";

export async function provisionPortal(db: IdentityDb, portal: PortalConfig): Promise<void> {
  await db.transaction(async (transaction) => {
    const createdAt = new Date();
    await transaction.insert(oauthClient).values({
      id: crypto.randomUUID(),
      clientId: PORTAL_CLIENT_ID,
      name: "Tampiloka Web Portal",
      applicationType: "web",
      redirectUris: [portal.redirectUri],
      responseTypes: ["code"],
      grantTypes: ["authorization_code", "refresh_token"],
      tokenEndpointAuthMethod: "none",
      requirePKCE: true,
      skipConsent: true,
      scopes: PORTAL_SCOPES,
      createdAt,
      updatedAt: createdAt,
    }).onConflictDoNothing({ target: oauthClient.clientId });

    await transaction.insert(oauthResource).values({
      id: crypto.randomUUID(),
      identifier: portal.issuer,
      name: "Tampiloka Identity API",
      allowedScopes: PORTAL_SCOPES,
      createdAt,
      updatedAt: createdAt,
    }).onConflictDoNothing({ target: oauthResource.identifier });

    const existingLink = transaction.select({ id: oauthClientResource.id })
      .from(oauthClientResource).where(and(
        eq(oauthClientResource.clientId, PORTAL_CLIENT_ID),
        eq(oauthClientResource.resourceId, portal.issuer),
      ));
    await transaction.run(sql`
      INSERT INTO oauth_client_resource (id, client_id, resource_id, created_at)
      SELECT ${crypto.randomUUID()}, ${PORTAL_CLIENT_ID}, ${portal.issuer}, ${createdAt.getTime()}
      WHERE ${notExists(existingLink)}
    `);

    if (!await isPortalReady(transaction, portal)) {
      throw new Error("Existing portal registration differs from the requested configuration");
    }
  });
}
