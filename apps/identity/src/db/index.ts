import { createClient, type Client } from "@libsql/client";
import { drizzle, type LibSQLDatabase } from "drizzle-orm/libsql";
import * as schema from "./schema.js";

export type IdentityDb = LibSQLDatabase<typeof schema>;

export interface CreateDbOptions {
  url: string;
  authToken?: string;
}

export function createIdentityDb(options: CreateDbOptions): {
  client: Client;
  db: IdentityDb;
} {
  const client = createClient({
    url: options.url,
    authToken: options.authToken || undefined,
  });
  const db = drizzle(client, { schema });
  return { client, db };
}
