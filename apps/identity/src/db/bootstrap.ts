import { readFile } from "node:fs/promises";
import type { Client } from "@libsql/client";

export async function bootstrapIdentitySchema(client: Client): Promise<void> {
  const migration = await readFile(
    new URL("../../drizzle/0001_identity.sql", import.meta.url),
    "utf8",
  );
  await client.batch(migration.split("--> statement-breakpoint"), "write");
}
