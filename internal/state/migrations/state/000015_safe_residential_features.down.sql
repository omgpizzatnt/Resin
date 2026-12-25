ALTER TABLE platforms DROP COLUMN disable_on_status_codes_json;
ALTER TABLE platforms DROP COLUMN asn_excludes_json;
ALTER TABLE platforms DROP COLUMN exclude_hosting;
ALTER TABLE subscriptions DROP COLUMN active_probe_disabled;
ALTER TABLE subscriptions DROP COLUMN dedup_max_per_endpoint;
ALTER TABLE subscriptions DROP COLUMN dedup_mode;
