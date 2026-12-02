import { readFile } from "node:fs/promises";
import type { Client } from "@libsql/client";

export async function bootstrapIdentitySchema(client: Client): Promise<void> {
  for (const name of ["0001_identity", "0002_internal_admin", "0003_native_delivery"]) {
    const migration = await readFile(
      new URL(`../../drizzle/${name}.sql`, import.meta.url),
      "utf8",
    );
    await client.batch(migration.split("--> statement-breakpoint"), "write");
  }
}
