CREATE TABLE IF NOT EXISTS internal_admin_grants (
  user_id TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE,
  capability TEXT NOT NULL CHECK (capability IN ('directory', 'staff', 'entitlements', 'feedback')),
  PRIMARY KEY (user_id, capability)
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS outlet_geofences (
  outlet_id TEXT PRIMARY KEY NOT NULL REFERENCES outlets(id) ON DELETE CASCADE,
  latitude REAL NOT NULL CHECK (latitude BETWEEN -90 AND 90),
  longitude REAL NOT NULL CHECK (longitude BETWEEN -180 AND 180),
  radius_meters INTEGER NOT NULL CHECK (radius_meters BETWEEN 1 AND 10000)
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS service_domains (
  hostname TEXT PRIMARY KEY NOT NULL,
  service_instance_id TEXT NOT NULL REFERENCES service_instances(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL
);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS service_domains_instance_idx ON service_domains (service_instance_id);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS organization_entitlements (
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  code TEXT NOT NULL,
  enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
  updated_at TEXT NOT NULL,
  PRIMARY KEY (organization_id, code)
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS outlet_entitlements (
  outlet_id TEXT NOT NULL REFERENCES outlets(id) ON DELETE CASCADE,
  code TEXT NOT NULL,
  enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
  updated_at TEXT NOT NULL,
  PRIMARY KEY (outlet_id, code)
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS workspace_feedback (
  id TEXT PRIMARY KEY NOT NULL,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  submitted_by_user_id TEXT REFERENCES user(id) ON DELETE SET NULL,
  source TEXT NOT NULL CHECK (source IN ('web', 'mobile', 'desktop')),
  message TEXT NOT NULL CHECK (length(message) BETWEEN 1 AND 2000),
  app_version TEXT,
  device_json TEXT,
  created_at TEXT NOT NULL,
  resolved_at TEXT,
  resolved_by_user_id TEXT REFERENCES user(id) ON DELETE SET NULL
);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS workspace_feedback_org_created_idx ON workspace_feedback (organization_id, created_at);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS workspace_feedback_screenshots (
  feedback_id TEXT PRIMARY KEY NOT NULL REFERENCES workspace_feedback(id) ON DELETE CASCADE,
  mime_type TEXT NOT NULL CHECK (mime_type IN ('image/png', 'image/jpeg')),
  data_base64 TEXT NOT NULL CHECK (length(data_base64) <= 349528),
  expires_at TEXT NOT NULL
);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS workspace_feedback_screenshots_expiry_idx ON workspace_feedback_screenshots (expires_at);
--> statement-breakpoint
INSERT INTO identity_migrations (version) VALUES ('0002_internal_admin') ON CONFLICT(version) DO NOTHING;
