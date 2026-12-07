DROP TABLE IF EXISTS internal_admin_grants_new;
--> statement-breakpoint
CREATE TABLE internal_admin_grants_new (
  user_id TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE,
  capability TEXT NOT NULL CHECK (capability IN ('directory', 'staff', 'entitlements', 'feedback', 'forms')),
  PRIMARY KEY (user_id, capability)
);
--> statement-breakpoint
INSERT OR IGNORE INTO internal_admin_grants_new (user_id, capability)
  SELECT user_id, capability FROM internal_admin_grants;
--> statement-breakpoint
DROP TABLE internal_admin_grants;
--> statement-breakpoint
ALTER TABLE internal_admin_grants_new RENAME TO internal_admin_grants;
--> statement-breakpoint
INSERT OR IGNORE INTO identity_migrations (version) VALUES ('0005_internal_admin_forms');
