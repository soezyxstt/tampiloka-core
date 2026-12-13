CREATE INDEX IF NOT EXISTS account_provider_account_idx ON account (provider_id, account_id);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS verification_identifier_idx ON verification (identifier);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS invitations_org_pending_idx ON invitations (organization_id, accepted_at, revoked_at, expires_at);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS native_push_deliveries_event_idx ON native_push_deliveries (event_id);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS native_push_deliveries_installation_idx ON native_push_deliveries (installation_id);
--> statement-breakpoint
INSERT OR IGNORE INTO identity_migrations (version) VALUES ('0006_identity_indexes');
