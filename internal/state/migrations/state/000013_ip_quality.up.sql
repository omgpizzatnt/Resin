CREATE TABLE IF NOT EXISTS ip_quality (
	ip             TEXT PRIMARY KEY,
	record_json    TEXT NOT NULL,
	updated_at_ns  INTEGER NOT NULL
);
