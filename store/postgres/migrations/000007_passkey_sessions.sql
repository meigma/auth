CREATE TABLE IF NOT EXISTS authkit_passkey_sessions (
    id text PRIMARY KEY,
    kind text NOT NULL CHECK (kind IN ('registration', 'login')),
    payload jsonb NOT NULL CHECK (jsonb_typeof(payload) = 'object'),
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS authkit_passkey_sessions_expires_at_idx
    ON authkit_passkey_sessions (expires_at);

INSERT INTO authkit_schema_migrations (version, name)
VALUES (7, '000007_passkey_sessions')
ON CONFLICT (version) DO NOTHING;
