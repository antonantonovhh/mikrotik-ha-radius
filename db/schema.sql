# FreeRADIUS + MikroTik HA Fleet Schema (PostgreSQL 16)
# Compatible with standard FreeRADIUS rlm_sql module + Web Admin Portal audit extensions.

CREATE TABLE IF NOT EXISTS radcheck (
    id SERIAL PRIMARY KEY,
    username VARCHAR(64) NOT NULL UNIQUE,
    attribute VARCHAR(64) NOT NULL DEFAULT 'Crypt-Password',
    op CHAR(2) NOT NULL DEFAULT ':=',
    value VARCHAR(253) NOT NULL,
    full_name VARCHAR(128) NOT NULL DEFAULT '',
    email VARCHAR(128) NOT NULL DEFAULT '',
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS radreply (
    id SERIAL PRIMARY KEY,
    username VARCHAR(64) NOT NULL,
    attribute VARCHAR(64) NOT NULL,
    op CHAR(2) NOT NULL DEFAULT ':=',
    value VARCHAR(253) NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_radreply_username ON radreply (username);

CREATE TABLE IF NOT EXISTS radusergroup (
    id SERIAL PRIMARY KEY,
    username VARCHAR(64) NOT NULL,
    groupname VARCHAR(64) NOT NULL,
    priority INTEGER NOT NULL DEFAULT 1,
    UNIQUE (username, groupname)
);

CREATE TABLE IF NOT EXISTS radgroupreply (
    id SERIAL PRIMARY KEY,
    groupname VARCHAR(64) NOT NULL,
    attribute VARCHAR(64) NOT NULL,
    op CHAR(2) NOT NULL DEFAULT ':=',
    value VARCHAR(253) NOT NULL,
    UNIQUE (groupname, attribute)
);

CREATE TABLE IF NOT EXISTS nas (
    id SERIAL PRIMARY KEY,
    nasname VARCHAR(128) NOT NULL UNIQUE,
    shortname VARCHAR(64) NOT NULL,
    type VARCHAR(32) NOT NULL DEFAULT 'mikrotik',
    ports INTEGER,
    secret VARCHAR(128) NOT NULL,
    routeros_version VARCHAR(16) NOT NULL DEFAULT 'v7',
    ospf_area VARCHAR(32) NOT NULL DEFAULT '0.0.0.0',
    loopback_ip VARCHAR(64) NOT NULL DEFAULT '',
    site VARCHAR(64) NOT NULL DEFAULT 'branch',
    status VARCHAR(32) NOT NULL DEFAULT 'online',
    description VARCHAR(255) NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS radpostauth (
    id BIGSERIAL PRIMARY KEY,
    username VARCHAR(64) NOT NULL,
    nas_ip VARCHAR(64) NOT NULL DEFAULT '',
    nas_name VARCHAR(64) NOT NULL DEFAULT '',
    reply VARCHAR(32) NOT NULL,
    mikrotik_group VARCHAR(32) NOT NULL DEFAULT '',
    radius_node VARCHAR(32) NOT NULL DEFAULT 'radius-primary',
    latency_ms INTEGER NOT NULL DEFAULT 12,
    reason VARCHAR(160) NOT NULL DEFAULT '',
    authdate TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_radpostauth_authdate ON radpostauth (authdate DESC);

CREATE TABLE IF NOT EXISTS radacct (
    radacctid BIGSERIAL PRIMARY KEY,
    acctsessionid VARCHAR(64) NOT NULL,
    username VARCHAR(64) NOT NULL,
    nasipaddress INET NOT NULL,
    acctstarttime TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    acctstoptime TIMESTAMPTZ,
    acctsessiontime INTEGER DEFAULT 0,
    callingstationid VARCHAR(64) DEFAULT '',
    acctterminatecause VARCHAR(64) DEFAULT ''
);

CREATE TABLE IF NOT EXISTS audit_log (
    id BIGSERIAL PRIMARY KEY,
    actor VARCHAR(64) NOT NULL DEFAULT 'admin',
    action VARCHAR(64) NOT NULL,
    target VARCHAR(128) NOT NULL,
    details TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Default MikroTik role groups (VSA: Mikrotik-Group)
INSERT INTO radgroupreply (groupname, attribute, op, value) VALUES
    ('net-full',  'Mikrotik-Group', ':=', 'full'),
    ('net-write', 'Mikrotik-Group', ':=', 'write'),
    ('net-read',  'Mikrotik-Group', ':=', 'read')
ON CONFLICT (groupname, attribute) DO NOTHING;
