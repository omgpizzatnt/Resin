CREATE TABLE IF NOT EXISTS ip_blocklist (
	ip             TEXT PRIMARY KEY,
	source         TEXT NOT NULL,
	blocked_at_ns  INTEGER NOT NULL
);
