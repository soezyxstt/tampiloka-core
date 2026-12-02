import { readFile } from "node:fs/promises";
import type { Client } from "@libsql/client";

export async function bootstrapIdentitySchema(client: Client): Promise<void> {
  for (const filename of ["0001_identity.sql", "0003_native_delivery.sql"]) {
    const migration = await readFile(new URL(`../../drizzle/${filename}`, import.meta.url), "utf8");
    await client.batch(migration.split("--> statement-breakpoint"), "write");
  }
}
