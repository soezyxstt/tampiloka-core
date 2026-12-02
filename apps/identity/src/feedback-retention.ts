import { lte } from "drizzle-orm";
import type { IdentityDb } from "./db/index.js";
import { workspaceFeedbackScreenshots } from "./db/schema.js";

export async function purgeExpiredFeedbackScreenshots(db: IdentityDb, now = new Date()) {
  await db.delete(workspaceFeedbackScreenshots)
    .where(lte(workspaceFeedbackScreenshots.expiresAt, now.toISOString()));
}
