import { and, desc, eq, gt, isNotNull, isNull } from "drizzle-orm";
import { z } from "zod";
import { EntitlementCodeSchema, FeedbackDeviceSchema } from "@tampiloka/contracts";
import type { IdentityDb } from "./db/index.js";
import {
  organizationEntitlements, outlets, outletEntitlements, user, workspaceFeedback, workspaceFeedbackScreenshots,
} from "./db/schema.js";
import type { AdminGuard, AdminRoutes } from "./internal-admin.js";
import { readInput } from "./request.js";
import { findOrganization, findOutlet } from "./workspace-directory.js";
import { invalidateWorkspaceFeaturesCache } from "./workspace-features.js";

const entitlementInput = z.object({
  outletId: z.string().min(1).nullable(),
  code: EntitlementCodeSchema,
  enabled: z.boolean().nullable(),
});
const feedbackUpdateInput = z.object({ resolved: z.boolean() });

export function registerAdminFeatures(app: AdminRoutes, db: IdentityDb, requireGrant: AdminGuard) {
  const entitlements = requireGrant("entitlements");
  const feedback = requireGrant("feedback");

  app.get("/organizations/:orgId/entitlements", entitlements, async (c) => {
    const orgId = c.req.param("orgId");
    if (!await findOrganization(db, orgId)) return c.json({ error: "NOT_FOUND" }, 404);
    const [organization, outlet] = await Promise.all([
      db.select({ code: organizationEntitlements.code, enabled: organizationEntitlements.enabled })
        .from(organizationEntitlements).where(eq(organizationEntitlements.organizationId, orgId)),
      db.select({ outletId: outletEntitlements.outletId, code: outletEntitlements.code, enabled: outletEntitlements.enabled })
        .from(outletEntitlements).innerJoin(outlets, eq(outlets.id, outletEntitlements.outletId))
        .where(eq(outlets.organizationId, orgId)),
    ]);
    return c.json({ organization, outlets: outlet });
  });

  app.put("/organizations/:orgId/entitlements", entitlements, async (c) => {
    const orgId = c.req.param("orgId");
    const input = entitlementInput.safeParse(await readInput(c.req.raw));
    if (!input.success) return c.json({ error: "VALIDATION_ERROR" }, 400);
    if (!await findOrganization(db, orgId)) return c.json({ error: "NOT_FOUND" }, 404);
    const { outletId, code, enabled } = input.data;
    const updatedAt = new Date().toISOString();

    if (outletId) {
      if (!await findOutlet(db, orgId, outletId)) return c.json({ error: "NOT_FOUND" }, 404);
      if (enabled === null) {
        await db.delete(outletEntitlements).where(and(eq(outletEntitlements.outletId, outletId), eq(outletEntitlements.code, code)));
      } else {
        await db.insert(outletEntitlements).values({ outletId, code, enabled, updatedAt }).onConflictDoUpdate({
          target: [outletEntitlements.outletId, outletEntitlements.code],
          set: { enabled, updatedAt },
        });
      }
    } else if (enabled === null) {
      await db.delete(organizationEntitlements)
        .where(and(eq(organizationEntitlements.organizationId, orgId), eq(organizationEntitlements.code, code)));
    } else {
      await db.insert(organizationEntitlements).values({ organizationId: orgId, code, enabled, updatedAt }).onConflictDoUpdate({
        target: [organizationEntitlements.organizationId, organizationEntitlements.code],
        set: { enabled, updatedAt },
      });
    }
    invalidateWorkspaceFeaturesCache(db, orgId);
    return c.json({ updated: true });
  });

  app.get("/organizations/:orgId/feedback", feedback, async (c) => {
    const orgId = c.req.param("orgId");
    if (!await findOrganization(db, orgId)) return c.json({ error: "NOT_FOUND" }, 404);
    const status = c.req.query("status");
    const offset = z.coerce.number().int().min(0).max(1_000_000).catch(0).parse(c.req.query("offset"));
    const pageSize = 50;
    const now = new Date().toISOString();
    const rows = await db.select({
      id: workspaceFeedback.id, source: workspaceFeedback.source, message: workspaceFeedback.message,
      createdAt: workspaceFeedback.createdAt, resolvedAt: workspaceFeedback.resolvedAt,
      appVersion: workspaceFeedback.appVersion, deviceJson: workspaceFeedback.deviceJson,
      screenshotExpiresAt: workspaceFeedbackScreenshots.expiresAt,
      sender: { name: user.name, email: user.email },
    }).from(workspaceFeedback).leftJoin(user, eq(user.id, workspaceFeedback.submittedByUserId))
      .leftJoin(workspaceFeedbackScreenshots, and(
        eq(workspaceFeedbackScreenshots.feedbackId, workspaceFeedback.id),
        gt(workspaceFeedbackScreenshots.expiresAt, now),
      ))
      .where(and(
        eq(workspaceFeedback.organizationId, orgId),
        status === "open" ? isNull(workspaceFeedback.resolvedAt) : undefined,
        status === "resolved" ? isNotNull(workspaceFeedback.resolvedAt) : undefined,
      )).orderBy(desc(workspaceFeedback.createdAt), desc(workspaceFeedback.id)).limit(pageSize + 1).offset(offset);
    const entries = rows.slice(0, pageSize).map(({ deviceJson, screenshotExpiresAt, ...entry }) => ({
      ...entry,
      device: deviceJson ? FeedbackDeviceSchema.parse(JSON.parse(deviceJson)) : null,
      screenshotAvailable: screenshotExpiresAt !== null,
    }));
    return c.json({ feedback: entries, nextOffset: rows.length > pageSize ? offset + pageSize : null });
  });

  app.get("/organizations/:orgId/feedback/:feedbackId/screenshot", feedback, async (c) => {
    const [attachment] = await db.select({
      dataBase64: workspaceFeedbackScreenshots.dataBase64,
      mimeType: workspaceFeedbackScreenshots.mimeType,
    }).from(workspaceFeedbackScreenshots).innerJoin(
      workspaceFeedback, eq(workspaceFeedback.id, workspaceFeedbackScreenshots.feedbackId),
    ).where(and(
      eq(workspaceFeedback.organizationId, c.req.param("orgId")),
      eq(workspaceFeedback.id, c.req.param("feedbackId")),
      gt(workspaceFeedbackScreenshots.expiresAt, new Date().toISOString()),
    ));
    if (!attachment) return c.json({ error: "NOT_FOUND" }, 404);
    const bytes = Uint8Array.from(atob(attachment.dataBase64), (byte) => byte.charCodeAt(0));
    const extension = attachment.mimeType === "image/png" ? "png" : "jpg";
    return c.body(bytes, 200, {
      "Content-Type": attachment.mimeType,
      "Content-Disposition": `attachment; filename="feedback-screenshot.${extension}"`,
      "X-Content-Type-Options": "nosniff",
    });
  });

  app.patch("/organizations/:orgId/feedback/:feedbackId", feedback, async (c) => {
    const input = feedbackUpdateInput.safeParse(await readInput(c.req.raw));
    if (!input.success) return c.json({ error: "VALIDATION_ERROR" }, 400);
    const [row] = await db.update(workspaceFeedback).set({
      resolvedAt: input.data.resolved ? new Date().toISOString() : null,
      resolvedByUserId: input.data.resolved ? c.get("actorId") : null,
    }).where(and(
      eq(workspaceFeedback.organizationId, c.req.param("orgId")), eq(workspaceFeedback.id, c.req.param("feedbackId")),
    )).returning({ resolvedAt: workspaceFeedback.resolvedAt });
    if (!row) return c.json({ error: "NOT_FOUND" }, 404);
    return c.json(row);
  });
}
