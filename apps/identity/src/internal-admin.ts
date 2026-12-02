import { eq } from "drizzle-orm";
import { Hono, type MiddlewareHandler } from "hono";
import { bodyLimit } from "hono/body-limit";
import {
  InternalAdminCapabilitySchema,
  type InternalAdminCapability,
} from "@tampiloka/contracts";
import type { IdentityDb } from "./db/index.js";
import { internalAdminGrants } from "./db/schema.js";
import { isTrustedWriteOrigin } from "./request.js";
import { registerAdminDirectory } from "./internal-admin-directory.js";
import { registerAdminStaff } from "./internal-admin-staff.js";
import { registerAdminFeatures } from "./internal-admin-features.js";

type AdminEnv = {
  Variables: { actorId: string; capabilities: InternalAdminCapability[] };
};

export type AdminRoutes = Hono<AdminEnv>;
export type AdminGuard = (capability: InternalAdminCapability) => MiddlewareHandler<AdminEnv>;

export function createInternalAdmin(options: {
  db: IdentityDb;
  authenticate: (request: Request) => Promise<{ user: { id: string; emailVerified: boolean } } | null>;
  trustedOrigins: readonly string[];
  trustServiceUrl: (url: string) => boolean;
}) {
  const { db } = options;
  const app = new Hono<AdminEnv>();

  app.use("*", bodyLimit({ maxSize: 16_384 }));
  app.use("*", async (c, next) => {
    c.header("Cache-Control", "no-store");
    const identity = await options.authenticate(c.req.raw);
    if (!identity) return c.json({ error: "UNAUTHORIZED" }, 401);
    if (!identity.user.emailVerified) return c.json({ error: "FORBIDDEN" }, 403);

    if (c.req.method !== "GET" && !isTrustedWriteOrigin(c.req.raw, options.trustedOrigins)) {
      return c.json({ error: "ORIGIN_FORBIDDEN" }, 403);
    }

    const grants = await db.select({ capability: internalAdminGrants.capability })
      .from(internalAdminGrants).where(eq(internalAdminGrants.userId, identity.user.id));
    const capabilities = InternalAdminCapabilitySchema.array().parse(grants.map((grant) => grant.capability));
    if (capabilities.length === 0) return c.json({ error: "FORBIDDEN" }, 403);
    c.set("actorId", identity.user.id);
    c.set("capabilities", capabilities);
    return next();
  });

  const requireGrant: AdminGuard = (capability) => async (c, next) => {
    if (!c.get("capabilities").includes(capability)) return c.json({ error: "FORBIDDEN" }, 403);
    return next();
  };

  app.get("/access", (c) => c.json({ capabilities: c.get("capabilities") }));
  registerAdminDirectory(app, db, requireGrant, options.trustServiceUrl);
  registerAdminStaff(app, db, requireGrant);
  registerAdminFeatures(app, db, requireGrant);
  return app;
}
