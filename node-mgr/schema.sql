CREATE TABLE IF NOT EXISTS nodes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    server_uuid TEXT NOT NULL,
    server_name TEXT,
    server_ip TEXT,
    name TEXT NOT NULL,
    protocol TEXT NOT NULL,
    port INTEGER NOT NULL,
    uuid_or_passwd TEXT NOT NULL,
    sni TEXT,
    public_key TEXT,
    private_key TEXT,
    short_id TEXT,
    flow TEXT,
    ws_path TEXT,
    enabled INTEGER DEFAULT 1,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    raw_link TEXT DEFAULT '',
    is_external INTEGER DEFAULT 0,
    is_relay INTEGER DEFAULT 0,
    relay_server_uuid TEXT DEFAULT '',
    relay_server_name TEXT DEFAULT '',
    relay_server_ip TEXT DEFAULT '',
    relay_port INTEGER DEFAULT 0,
    is_landing INTEGER DEFAULT 0,
    is_failover INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS subscriptions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    token TEXT UNIQUE NOT NULL,
    name TEXT DEFAULT 'default',
    enabled INTEGER DEFAULT 1,
    remark TEXT DEFAULT '',
    user_uuid TEXT DEFAULT '',
    traffic_limit_bytes INTEGER DEFAULT 0,
    traffic_used_bytes INTEGER DEFAULT 0,
    expire_time TEXT DEFAULT '',
    max_devices INTEGER DEFAULT 0,
    last_seen INTEGER DEFAULT 0,
    last_seen_ip TEXT DEFAULT '',
    last_seen_server TEXT DEFAULT '',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS node_agents (
    server_uuid TEXT PRIMARY KEY,
    token TEXT,
    last_sync TIMESTAMP,
    status TEXT
);

CREATE TABLE IF NOT EXISTS agent_heartbeats (
    token TEXT PRIMARY KEY,
    last_seen INTEGER
);

CREATE TABLE IF NOT EXISTS server_traffic_baselines (
    uuid TEXT PRIMARY KEY,
    baseline_up INTEGER DEFAULT 0,
    baseline_down INTEGER DEFAULT 0,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS subscription_rules (
    id INTEGER PRIMARY KEY,
    direct_bt INTEGER DEFAULT 1,
    direct_cn INTEGER DEFAULT 1,
    direct_lan INTEGER DEFAULT 1,
    block_ads INTEGER DEFAULT 0,
    enable_auto_group INTEGER DEFAULT 1,
    final_match TEXT DEFAULT 'PROXY',
    custom_rules TEXT DEFAULT '',
    proxy_ai INTEGER DEFAULT 0,
    proxy_tg INTEGER DEFAULT 0,
    proxy_media INTEGER DEFAULT 0,
    proxy_dev INTEGER DEFAULT 0,
    direct_games INTEGER DEFAULT 0,
    target_ai TEXT DEFAULT 'PROXY',
    target_tg TEXT DEFAULT 'PROXY',
    target_media TEXT DEFAULT 'PROXY',
    target_dev TEXT DEFAULT 'PROXY',
    target_games TEXT DEFAULT 'DIRECT',
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

INSERT OR IGNORE INTO subscription_rules (id, direct_bt, direct_cn, direct_lan, block_ads, enable_auto_group, final_match, custom_rules)
VALUES (1, 1, 1, 1, 0, 1, 'PROXY', '');

CREATE TABLE IF NOT EXISTS notification_channels (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    type TEXT NOT NULL,
    name TEXT NOT NULL,
    enabled INTEGER DEFAULT 1,
    config TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS notification_rules (
    rule_key TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    category TEXT NOT NULL,
    description TEXT NOT NULL,
    enabled INTEGER DEFAULT 1,
    config TEXT NOT NULL,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS notification_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_key TEXT,
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    channel TEXT NOT NULL,
    status TEXT NOT NULL,
    error TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS notification_states (
    state_key TEXT PRIMARY KEY,
    state_val TEXT,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS subscription_access_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    token TEXT NOT NULL,
    sub_name TEXT DEFAULT '',
    client_ip TEXT NOT NULL,
    user_agent TEXT DEFAULT '',
    format TEXT DEFAULT '',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS user_device_sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sub_id INTEGER NOT NULL,
    device_key TEXT NOT NULL,
    device_type TEXT NOT NULL DEFAULT 'proxy',
    device_ip TEXT DEFAULT '',
    server_uuid TEXT DEFAULT '',
    last_seen INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    blocked_until INTEGER DEFAULT 0,
    UNIQUE(sub_id, device_type, device_key)
);

CREATE TABLE IF NOT EXISTS server_ssh_credentials (
    server_uuid TEXT PRIMARY KEY,
    host TEXT NOT NULL DEFAULT '',
    port INTEGER NOT NULL DEFAULT 22,
    username TEXT NOT NULL DEFAULT 'root',
    auth_type TEXT NOT NULL DEFAULT 'password',
    secret_enc TEXT NOT NULL DEFAULT '',
    verified INTEGER NOT NULL DEFAULT 0,
    auto_repair INTEGER NOT NULL DEFAULT 0,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS trusted_admin_devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id TEXT NOT NULL UNIQUE,
    token_hash TEXT NOT NULL,
    user_uuid TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL DEFAULT '',
    ip_addr TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_used_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS traffic_period_usage (
    period_type TEXT NOT NULL,
    period_key TEXT NOT NULL,
    scope_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    up_bytes INTEGER NOT NULL DEFAULT 0,
    down_bytes INTEGER NOT NULL DEFAULT 0,
    total_bytes INTEGER NOT NULL DEFAULT 0,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (period_type, period_key, scope_type, entity_id)
);

CREATE TABLE IF NOT EXISTS server_nic_checkpoints (
    server_uuid TEXT PRIMARY KEY,
    last_raw_up INTEGER NOT NULL DEFAULT 0,
    last_raw_down INTEGER NOT NULL DEFAULT 0,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- 高频查询优化索引
CREATE INDEX IF NOT EXISTS idx_nodes_server_uuid ON nodes(server_uuid);
CREATE INDEX IF NOT EXISTS idx_nodes_enabled ON nodes(enabled);
CREATE INDEX IF NOT EXISTS idx_subscriptions_token ON subscriptions(token);
CREATE INDEX IF NOT EXISTS idx_notification_logs_created ON notification_logs(created_at);
CREATE INDEX IF NOT EXISTS idx_sub_access_logs_created ON subscription_access_logs(created_at);
CREATE INDEX IF NOT EXISTS idx_sub_access_logs_token ON subscription_access_logs(token);
CREATE INDEX IF NOT EXISTS idx_user_dev_sub_seen ON user_device_sessions(sub_id, last_seen);
CREATE INDEX IF NOT EXISTS idx_trusted_dev_hash ON trusted_admin_devices(token_hash);
CREATE INDEX IF NOT EXISTS idx_traffic_period_lookup ON traffic_period_usage(period_type, period_key, scope_type);

