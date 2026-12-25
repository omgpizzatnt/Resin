CREATE TABLE IF NOT EXISTS platform_node_disables (
    platform_id TEXT NOT NULL,
    node_hash   TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    disabled_at_ns INTEGER NOT NULL,
    PRIMARY KEY (platform_id, node_hash)
);
