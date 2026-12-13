import { readFile } from "node:fs/promises";
import type { Client } from "@libsql/client";

export async function bootstrapIdentitySchema(client: Client): Promise<void> {
  for (const name of ["0001_identity", "0002_internal_admin", "0003_client_landings", "0004_native_delivery", "0005_internal_admin_forms", "0006_identity_indexes"]) {
    const migration = await readFile(
      new URL(`../../drizzle/${name}.sql`, import.meta.url),
      "utf8",
    );
    await client.batch(migration.split("--> statement-breakpoint"), "write");
  }
}
