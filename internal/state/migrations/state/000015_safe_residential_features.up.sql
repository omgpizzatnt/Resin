ALTER TABLE subscriptions ADD COLUMN dedup_mode TEXT NOT NULL DEFAULT 'none';
ALTER TABLE subscriptions ADD COLUMN dedup_max_per_endpoint INTEGER NOT NULL DEFAULT 1;
ALTER TABLE subscriptions ADD COLUMN active_probe_disabled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE platforms ADD COLUMN exclude_hosting INTEGER NOT NULL DEFAULT 0;
ALTER TABLE platforms ADD COLUMN asn_excludes_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE platforms ADD COLUMN disable_on_status_codes_json TEXT NOT NULL DEFAULT '[]';
