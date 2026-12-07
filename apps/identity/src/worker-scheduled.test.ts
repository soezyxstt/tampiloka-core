import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { bootstrapIdentitySchema } from "./db/bootstrap.js";
import { createIdentityDb, type IdentityDb } from "./db/index.js";
import {
  memberships, nativePushDevices, organizations, outlets, serviceInstances, user,
  workspaceFeedback, workspaceFeedbackScreenshots,
} from "./db/schema.js";
import worker from "./worker.js";

// The Identity Worker runs on a single "* * * * *" cron (Cloudflare Workers
// Free allows only 5 crons per account). The minutely task is the native
// delivery sweep (observable here as deletion of the expired push device);
// the hourly task is the feedback-screenshot purge, which must now fire at
// UTC :15 on that same cron instead of on a separate "15 * * * *" cron.
describe("worker scheduled crons (collapsed to one cron)", () => {
  async function seedExpiredWork(db: IdentityDb) {
    await db.insert(nativePushDevices).values({
      installationId: "installation_expired", userId: "staff", orgId: "org_cafe",
      outletId: "outlet_one", serviceId: "svc_cafe", provider: "fcm",
      token: "fixture-expired-device-token", expiresAt: Date.now() - 60_000,
    });
    await db.insert(workspaceFeedback).values({
      id: "feedback_expired", organizationId: "org_cafe", source: "desktop",
      message: "fixture", createdAt: new Date().toISOString(),
    });
    await db.insert(workspaceFeedbackScreenshots).values({
      feedbackId: "feedback_expired", mimeType: "image/png",
      dataBase64: "fixture-screenshot", expiresAt: "2000-01-01T00:00:00.000Z",
    });
  }

  async function createSeededDb() {
    const directory = await mkdtemp(join(tmpdir(), "tampiloka-scheduled-test-"));
    const databaseUrl = `file:${join(directory, "identity.db")}`;
    const { db, client } = createIdentityDb({ url: databaseUrl });
    await bootstrapIdentitySchema(client);
    const created = new Date();
    const createdAt = created.toISOString();
    await db.insert(user).values({ id: "staff", name: "Staff", email: "staff@example.test", createdAt: created, updatedAt: created });
    await db.insert(organizations).values({ id: "org_cafe", slug: "coffee", name: "Coffee", createdAt, updatedAt: createdAt });
    await db.insert(memberships).values({ id: "membership", organizationId: "org_cafe", userId: "staff", createdAt });
    await db.insert(outlets).values({ id: "outlet_one", organizationId: "org_cafe", slug: "one", name: "One", createdAt });
    await db.insert(serviceInstances).values({ id: "svc_cafe", organizationId: "org_cafe", label: "Cafe", serviceType: "cafe", baseUrl: "https://tenant.tampiloka.site", createdAt });
    await seedExpiredWork(db);
    return { directory, client, db, databaseUrl };
  }

  function scheduledEnv(databaseUrl: string) {
    return {
      DATABASE_URL: databaseUrl,
      DATABASE_AUTH_TOKEN: "fixture-database-bearer",
      BETTER_AUTH_SECRET: "local-fixture-identity",
      BETTER_AUTH_URL: "https://identity.test",
      PORTAL_REDIRECT_URI: "https://portal.test/auth/callback",
      NATIVE_PUSH_PUBLISHER_KEY: "local-fixture-publisher-key",
    };
  }

  const atUtcMinute = (minute: number) => Date.UTC(2026, 0, 1, 12, minute, 0);

  it("at UTC :14 runs only the minutely sweep, not the hourly purge", async () => {
    const { directory, client, db, databaseUrl } = await createSeededDb();
    try {
      await worker.scheduled(
        { cron: "* * * * *", scheduledTime: atUtcMinute(14) },
        scheduledEnv(databaseUrl),
      );
      // Minutely sweep ran: the expired push device was deleted.
      expect(await db.select().from(nativePushDevices)).toHaveLength(0);
      // Hourly purge did not run: the expired screenshot is still retained.
      expect(await db.select().from(workspaceFeedbackScreenshots)).toHaveLength(1);
    } finally {
      client.close();
      await rm(directory, { recursive: true, force: true });
    }
  });

  it("at UTC :15 on cron '* * * * *' runs both the minutely sweep and the hourly purge", async () => {
    const { directory, client, db, databaseUrl } = await createSeededDb();
    try {
      await worker.scheduled(
        { cron: "* * * * *", scheduledTime: atUtcMinute(15) },
        scheduledEnv(databaseUrl),
      );
      expect(await db.select().from(nativePushDevices)).toHaveLength(0);
      expect(await db.select().from(workspaceFeedbackScreenshots)).toHaveLength(0);
    } finally {
      client.close();
      await rm(directory, { recursive: true, force: true });
    }
  });

  it("explicit cron '15 * * * *' still triggers the hourly purge", async () => {
    const { directory, client, db, databaseUrl } = await createSeededDb();
    try {
      await worker.scheduled({ cron: "15 * * * *" }, scheduledEnv(databaseUrl));
      expect(await db.select().from(workspaceFeedbackScreenshots)).toHaveLength(0);
    } finally {
      client.close();
      await rm(directory, { recursive: true, force: true });
    }
  });
});
