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

export interface AdminActor {
  id: string;
  email: string;
  name: string;
  emailVerified: boolean;
}

type AdminEnv = {
  Variables: { actorId: string; actor: AdminActor; capabilities: InternalAdminCapability[] };
};

export type AdminRoutes = Hono<AdminEnv>;
export type AdminGuard = (capability: InternalAdminCapability) => MiddlewareHandler<AdminEnv>;

export function createInternalAdmin(options: {
  db: IdentityDb;
  authenticate: (request: Request) => Promise<{ user: AdminActor } | null>;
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
    const capabilities: InternalAdminCapability[] = [];
    for (const grant of grants) {
      const parsed = InternalAdminCapabilitySchema.safeParse(grant.capability);
      if (parsed.success) capabilities.push(parsed.data);
    }
    if (capabilities.length === 0) return c.json({ error: "FORBIDDEN" }, 403);
    c.set("actorId", identity.user.id);
    c.set("actor", identity.user);
    c.set("capabilities", capabilities);
    return next();
  });

  const requireGrant: AdminGuard = (capability) => async (c, next) => {
    if (!c.get("capabilities").includes(capability)) return c.json({ error: "FORBIDDEN" }, 403);
    return next();
  };

  app.get("/access", (c) => c.json({ capabilities: c.get("capabilities") }));

  // Operator identity for the first-party web admin (tampiloka.site). The
  // caller wiring in app.ts additionally accepts the standard Bearer JWT
  // verifier for this read-only route only; every other admin route stays
  // cookie-session-only. Reaching this handler means the caller is
  // authenticated, has a verified email and holds at least one active
  // internal-admin grant (see the middleware above: 401 / 403 otherwise).
  app.get("/me", (c) => {
    const actor = c.get("actor");
    return c.json({
      user: {
        id: actor.id,
        email: actor.email,
        name: actor.name,
        emailVerified: actor.emailVerified,
      },
      capabilities: c.get("capabilities"),
    });
  });
  registerAdminDirectory(app, db, requireGrant, options.trustServiceUrl);
  registerAdminStaff(app, db, requireGrant);
  registerAdminFeatures(app, db, requireGrant);
  return app;
}
