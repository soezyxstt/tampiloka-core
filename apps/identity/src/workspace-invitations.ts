import type { z } from "zod";
import type { CreateInvitationInputSchema } from "@tampiloka/contracts";
import type { IdentityDb } from "./db/index.js";
import { invitations } from "./db/schema.js";
import { generateIdentityId } from "./workspace-directory.js";

export async function issueWorkspaceInvitation(
  db: Pick<IdentityDb, "insert">,
  organizationId: string,
  actorId: string,
  input: z.infer<typeof CreateInvitationInputSchema>,
) {
  const now = new Date();
  const invitation = {
    id: generateIdentityId("inv"),
    token: generateIdentityId("tok"),
    organizationId,
    email: input.email.toLowerCase(),
    outletId: input.outletId ?? null,
    serviceInstanceId: input.serviceInstanceId ?? null,
    role: input.role,
    expiresAt: new Date(now.getTime() + input.expiresInHours * 3_600_000).toISOString(),
  };
  await db.insert(invitations).values({
    ...invitation,
    invitedByUserId: actorId,
    createdAt: now.toISOString(),
  });
  return invitation;
}
