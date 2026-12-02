import { and, eq, notExists, sql } from "drizzle-orm";
import type { IdentityDb } from "./index.js";
import { oauthClient, oauthClientResource, oauthResource } from "./schema.js";
import { firstPartyClients, isPortalReady, PORTAL_SCOPES, type PortalConfig } from "../portal.js";

export async function provisionPortal(db: IdentityDb, portal: PortalConfig): Promise<void> {
  await db.transaction(async (transaction) => {
    const createdAt = new Date();
    await transaction.insert(oauthResource).values({
      id: crypto.randomUUID(),
      identifier: portal.issuer,
      name: "Tampiloka Identity API",
      allowedScopes: PORTAL_SCOPES,
      createdAt,
      updatedAt: createdAt,
    }).onConflictDoNothing({ target: oauthResource.identifier });

    for (const { clientId, name, applicationType, redirectUri } of firstPartyClients(portal)) {
      await transaction.insert(oauthClient).values({
        id: crypto.randomUUID(),
        clientId,
        name,
        applicationType,
        redirectUris: [redirectUri],
        responseTypes: ["code"],
        grantTypes: ["authorization_code", "refresh_token"],
        tokenEndpointAuthMethod: "none",
        requirePKCE: true,
        skipConsent: true,
        scopes: PORTAL_SCOPES,
        createdAt,
        updatedAt: createdAt,
      }).onConflictDoNothing({ target: oauthClient.clientId });

      const existingLink = transaction.select({ id: oauthClientResource.id })
        .from(oauthClientResource).where(and(
          eq(oauthClientResource.clientId, clientId),
          eq(oauthClientResource.resourceId, portal.issuer),
        ));
      await transaction.run(sql`
        INSERT INTO oauth_client_resource (id, client_id, resource_id, created_at)
        SELECT ${crypto.randomUUID()}, ${clientId}, ${portal.issuer}, ${createdAt.getTime()}
        WHERE ${notExists(existingLink)}
      `);
    }

    if (!await isPortalReady(transaction, portal)) {
      throw new Error("Existing portal registration differs from the requested configuration");
    }
  });
}
