CREATE TABLE IF NOT EXISTS native_push_devices (
  installation_id TEXT PRIMARY KEY NOT NULL,
  user_id TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  outlet_id TEXT NOT NULL REFERENCES outlets(id) ON DELETE CASCADE,
  service_id TEXT NOT NULL REFERENCES service_instances(id) ON DELETE CASCADE,
  provider TEXT NOT NULL CHECK (provider IN ('fcm', 'apns')),
  token TEXT NOT NULL UNIQUE,
  expires_at INTEGER NOT NULL
);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS native_push_devices_scope_idx ON native_push_devices (organization_id, outlet_id, service_id, expires_at);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS native_order_notices (
  cursor INTEGER PRIMARY KEY AUTOINCREMENT,
  event_id TEXT NOT NULL UNIQUE,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  outlet_id TEXT NOT NULL REFERENCES outlets(id) ON DELETE CASCADE,
  service_id TEXT NOT NULL REFERENCES service_instances(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL
);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS native_order_notices_scope_idx ON native_order_notices (organization_id, outlet_id, service_id, cursor);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS native_push_deliveries (
  id TEXT PRIMARY KEY NOT NULL,
  event_id TEXT NOT NULL REFERENCES native_order_notices(event_id) ON DELETE CASCADE,
  installation_id TEXT NOT NULL REFERENCES native_push_devices(installation_id) ON DELETE CASCADE,
  available_at INTEGER NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  done_at INTEGER
);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS native_push_deliveries_pending_idx ON native_push_deliveries (done_at, available_at);
--> statement-breakpoint
INSERT OR IGNORE INTO identity_migrations (version) VALUES ('0004_native_delivery');
