CREATE TABLE IF NOT EXISTS client_landings (
  project_id TEXT PRIMARY KEY NOT NULL,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  origin TEXT NOT NULL UNIQUE,
  service_id TEXT NOT NULL UNIQUE REFERENCES service_instances(id) ON DELETE CASCADE,
  client_id TEXT NOT NULL UNIQUE REFERENCES oauth_client(client_id) ON DELETE CASCADE
);
--> statement-breakpoint
INSERT INTO identity_migrations (version) VALUES ('0003_client_landings') ON CONFLICT(version) DO NOTHING;
