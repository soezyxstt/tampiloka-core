import { and, eq, sql } from "drizzle-orm";
import { z } from "zod";
import { InternalAdminCapabilitySchema } from "@tampiloka/contracts";
import { createIdentityDb } from "./db/index.js";
import { internalAdminGrants, user } from "./db/schema.js";

const [emailArgument, ...capabilityArguments] = process.argv.slice(2);
const email = z.string().email().safeParse(emailArgument?.trim().toLowerCase());
const revoke = capabilityArguments.length === 1 && capabilityArguments[0] === "--revoke";
const capabilities = InternalAdminCapabilitySchema.array().nonempty().safeParse(capabilityArguments);
const { DATABASE_URL, DATABASE_AUTH_TOKEN } = process.env;

if (!DATABASE_URL || !email.success || (!revoke && !capabilities.success)) {
  console.error(
    `Provide DATABASE_URL, a verified Identity email and capabilities: ${InternalAdminCapabilitySchema.options.join(" ")}. Use --revoke to remove all grants.`,
  );
  process.exit(1);
}

const { client, db } = createIdentityDb({ url: DATABASE_URL, authToken: DATABASE_AUTH_TOKEN });
try {
  await db.transaction(async (tx) => {
    const [account, duplicate] = await tx.select({ id: user.id }).from(user).where(and(
      sql`lower(${user.email}) = ${email.data}`,
      revoke ? undefined : eq(user.emailVerified, true),
    )).limit(2);
    if (!account || duplicate) throw new Error("Identity account is missing or ambiguous");
    await tx.delete(internalAdminGrants).where(eq(internalAdminGrants.userId, account.id));
    if (capabilities.success) {
      await tx.insert(internalAdminGrants).values(
        [...new Set(capabilities.data)].map((capability) => ({ userId: account.id, capability })),
      );
    }
  });
  console.log("Internal admin access updated");
} catch {
  console.error("Internal admin provisioning failed. Check the Identity account and database migration.");
  process.exitCode = 1;
} finally {
  client.close();
}
