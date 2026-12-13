import { readFile } from "node:fs/promises";
import { createClient } from "@libsql/client";
import { expect, it } from "vitest";
import { bootstrapIdentitySchema } from "./bootstrap.js";

it("upgrades the Phase 3 schema without losing migration history", async () => {
  const client = createClient({ url: "file::memory:" });
  const previous = ["0001_identity", "0002_internal_admin", "0003_client_landings"];
  try {
    for (const name of previous) {
      const migration = await readFile(new URL(`../../drizzle/${name}.sql`, import.meta.url), "utf8");
      await client.batch(migration.split("--> statement-breakpoint"), "write");
    }
    await bootstrapIdentitySchema(client);
    await bootstrapIdentitySchema(client);
    const applied = await client.execute("SELECT version FROM identity_migrations ORDER BY version");
    expect(applied.rows.map(row => row.version)).toEqual([...previous, "0004_native_delivery", "0005_internal_admin_forms", "0006_identity_indexes"]);
    const tables = await client.execute(`
      SELECT name FROM sqlite_master WHERE type = 'table' AND name IN
        ('client_landings', 'native_push_devices', 'native_order_notices', 'native_push_deliveries')
      ORDER BY name
    `);
    expect(tables.rows.map(row => row.name)).toEqual([
      "client_landings", "native_order_notices", "native_push_deliveries", "native_push_devices",
    ]);
  } finally {
    client.close();
  }
});
