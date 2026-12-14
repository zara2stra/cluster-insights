CREATE EXTENSION IF NOT EXISTS timescaledb;

CREATE TABLE IF NOT EXISTS environments (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL DEFAULT 'linux',
    description TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS nodes (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    environment_id UUID NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    hostname TEXT NOT NULL,
    primary_ip TEXT,
    agent_version TEXT,
    last_seen TIMESTAMPTZ,
    removed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (environment_id, hostname)
);

ALTER TABLE nodes ADD COLUMN IF NOT EXISTS removed_at TIMESTAMPTZ;

CREATE TABLE IF NOT EXISTS node_inventory (
    node_id UUID PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
    collected_at TIMESTAMPTZ NOT NULL,
    kernel TEXT,
    distro TEXT,
    arch TEXT,
    cpu_model TEXT,
    sockets INT,
    cores_per_socket INT,
    threads_per_core INT,
    cpus INT,
    mem_total_bytes BIGINT,
    vm_count INT,
    vms JSONB NOT NULL DEFAULT '[]'::jsonb,
    packages JSONB NOT NULL DEFAULT '{}'::jsonb,
    addresses JSONB NOT NULL DEFAULT '[]'::jsonb,
    extra JSONB NOT NULL DEFAULT '{}'::jsonb,
    hardware JSONB NOT NULL DEFAULT '{}'::jsonb
);

ALTER TABLE node_inventory ADD COLUMN IF NOT EXISTS hardware JSONB NOT NULL DEFAULT '{}'::jsonb;

CREATE TABLE IF NOT EXISTS disks (
    node_id UUID NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    size_bytes BIGINT,
    rotational BOOLEAN,
    model TEXT,
    PRIMARY KEY (node_id, name)
);

CREATE TABLE IF NOT EXISTS nics (
    node_id UUID NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    mac TEXT,
    operstate TEXT,
    addresses JSONB NOT NULL DEFAULT '[]'::jsonb,
    kind TEXT,
    speed_mbps INT,
    PRIMARY KEY (node_id, name)
);

CREATE TABLE IF NOT EXISTS removed_hosts (
    environment_name TEXT NOT NULL,
    hostname TEXT NOT NULL,
    removed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (environment_name, hostname)
);

CREATE TABLE IF NOT EXISTS annotations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    target_type TEXT NOT NULL CHECK (target_type IN ('environment', 'node')),
    target_id UUID NOT NULL,
    key TEXT NOT NULL,
    value TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (target_type, target_id, key)
);

CREATE TABLE IF NOT EXISTS metric_load (
    ts TIMESTAMPTZ NOT NULL,
    node_id UUID NOT NULL,
    load1 DOUBLE PRECISION NOT NULL,
    load5 DOUBLE PRECISION NOT NULL,
    load15 DOUBLE PRECISION NOT NULL,
    UNIQUE (node_id, ts)
);

CREATE TABLE IF NOT EXISTS metric_mem (
    ts TIMESTAMPTZ NOT NULL,
    node_id UUID NOT NULL,
    mem_total BIGINT NOT NULL,
    mem_available BIGINT NOT NULL,
    mem_free BIGINT NOT NULL,
    buffers BIGINT NOT NULL,
    cached BIGINT NOT NULL,
    swap_total BIGINT NOT NULL,
    swap_free BIGINT NOT NULL,
    UNIQUE (node_id, ts)
);

CREATE TABLE IF NOT EXISTS metric_cpu (
    ts TIMESTAMPTZ NOT NULL,
    node_id UUID NOT NULL,
    cpu TEXT NOT NULL,
    usr DOUBLE PRECISION NOT NULL,
    nice DOUBLE PRECISION NOT NULL,
    sys DOUBLE PRECISION NOT NULL,
    iowait DOUBLE PRECISION NOT NULL,
    irq DOUBLE PRECISION NOT NULL,
    soft DOUBLE PRECISION NOT NULL,
    steal DOUBLE PRECISION NOT NULL,
    guest DOUBLE PRECISION NOT NULL,
    idle DOUBLE PRECISION NOT NULL,
    UNIQUE (node_id, cpu, ts)
);

CREATE TABLE IF NOT EXISTS metric_disk (
    ts TIMESTAMPTZ NOT NULL,
    node_id UUID NOT NULL,
    device TEXT NOT NULL,
    read_await_ms DOUBLE PRECISION,
    write_await_ms DOUBLE PRECISION,
    read_iops DOUBLE PRECISION NOT NULL,
    write_iops DOUBLE PRECISION NOT NULL,
    read_bps DOUBLE PRECISION NOT NULL,
    write_bps DOUBLE PRECISION NOT NULL,
    UNIQUE (node_id, device, ts)
);

CREATE TABLE IF NOT EXISTS metric_net (
    ts TIMESTAMPTZ NOT NULL,
    node_id UUID NOT NULL,
    iface TEXT NOT NULL,
    rx_bps DOUBLE PRECISION NOT NULL,
    tx_bps DOUBLE PRECISION NOT NULL,
    rx_pps DOUBLE PRECISION NOT NULL,
    tx_pps DOUBLE PRECISION NOT NULL,
    UNIQUE (node_id, iface, ts)
);

SELECT create_hypertable('metric_load', 'ts', chunk_time_interval => INTERVAL '1 day', if_not_exists => TRUE);
SELECT create_hypertable('metric_mem', 'ts', chunk_time_interval => INTERVAL '1 day', if_not_exists => TRUE);
SELECT create_hypertable('metric_cpu', 'ts', chunk_time_interval => INTERVAL '1 day', if_not_exists => TRUE);
SELECT create_hypertable('metric_disk', 'ts', chunk_time_interval => INTERVAL '1 day', if_not_exists => TRUE);
SELECT create_hypertable('metric_net', 'ts', chunk_time_interval => INTERVAL '1 day', if_not_exists => TRUE);

CREATE TABLE IF NOT EXISTS ping_results (
    ts TIMESTAMPTZ NOT NULL,
    node_id UUID NOT NULL,
    ok BOOLEAN NOT NULL,
    rtt_ms DOUBLE PRECISION,
    UNIQUE (node_id, ts)
);

SELECT create_hypertable('ping_results', 'ts', chunk_time_interval => INTERVAL '7 days', if_not_exists => TRUE);

CREATE TABLE IF NOT EXISTS disk_smart (
    node_id UUID NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    device TEXT NOT NULL,
    collected_at TIMESTAMPTZ NOT NULL,
    body TEXT NOT NULL DEFAULT '',
    counters JSONB NOT NULL DEFAULT '{}'::jsonb,
    PRIMARY KEY (node_id, device)
);

CREATE TABLE IF NOT EXISTS ipmi_events (
    node_id UUID NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    event_key TEXT NOT NULL,
    record_id TEXT NOT NULL DEFAULT '',
    recorded_at TEXT NOT NULL DEFAULT '',
    message TEXT NOT NULL DEFAULT '',
    raw TEXT NOT NULL DEFAULT '',
    first_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (node_id, event_key)
);

CREATE TABLE IF NOT EXISTS nic_counters (
    node_id UUID NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    iface TEXT NOT NULL,
    collected_at TIMESTAMPTZ NOT NULL,
    counters JSONB NOT NULL DEFAULT '{}'::jsonb,
    PRIMARY KEY (node_id, iface)
);

CREATE TABLE IF NOT EXISTS host_bonds (
    node_id UUID PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
    collected_at TIMESTAMPTZ NOT NULL,
    body TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS host_lldp (
    node_id UUID PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
    collected_at TIMESTAMPTZ NOT NULL,
    available BOOLEAN NOT NULL DEFAULT TRUE,
    body TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS host_boot (
    node_id UUID PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
    collected_at TIMESTAMPTZ NOT NULL,
    body JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE TABLE IF NOT EXISTS alerts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    environment_id UUID NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    node_id UUID NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    alert_key TEXT NOT NULL,
    title TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'acknowledged')),
    active BOOLEAN NOT NULL DEFAULT TRUE,
    last_value DOUBLE PRECISION,
    acked_value DOUBLE PRECISION,
    opened_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    acked_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (node_id, kind, alert_key)
);

CREATE INDEX IF NOT EXISTS alerts_env_status ON alerts (environment_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS alert_settings (
    rule_id TEXT PRIMARY KEY,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    values JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
