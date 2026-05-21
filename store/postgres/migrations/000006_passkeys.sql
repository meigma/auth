CREATE TABLE IF NOT EXISTS authkit_passkey_users (
    rp_id text NOT NULL CHECK (rp_id <> ''),
    principal_id text NOT NULL REFERENCES authkit_principals(id) ON DELETE RESTRICT,
    user_handle bytea NOT NULL CHECK (octet_length(user_handle) > 0),
    name text NOT NULL,
    display_name text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (rp_id, principal_id),
    UNIQUE (rp_id, user_handle)
);

CREATE TABLE IF NOT EXISTS authkit_passkey_credentials (
    rp_id text NOT NULL CHECK (rp_id <> ''),
    credential_id bytea NOT NULL CHECK (octet_length(credential_id) > 0),
    principal_id text NOT NULL,
    user_handle bytea NOT NULL,
    webauthn jsonb NOT NULL CHECK (jsonb_typeof(webauthn) = 'object'),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (rp_id, credential_id),
    FOREIGN KEY (rp_id, principal_id)
        REFERENCES authkit_passkey_users(rp_id, principal_id) ON DELETE RESTRICT,
    FOREIGN KEY (rp_id, user_handle)
        REFERENCES authkit_passkey_users(rp_id, user_handle) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS authkit_passkey_credentials_user_handle_idx
    ON authkit_passkey_credentials (rp_id, user_handle);

INSERT INTO authkit_schema_migrations (version, name)
VALUES (6, '000006_passkeys')
ON CONFLICT (version) DO NOTHING;
