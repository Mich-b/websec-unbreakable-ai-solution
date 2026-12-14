#!/bin/sh
# Runs once, on first start of an empty data volume (docker-entrypoint-initdb.d).
# One database and one least-privilege role per component; passwords come from the environment
# and are passed as psql variables (quoted by psql with :'var', so no SQL injection via the password).
set -eu

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres \
  -v app_pw="$APP_DB_PASSWORD" -v kc_pw="$KC_DB_PASSWORD" -v fga_pw="$FGA_DB_PASSWORD" <<'SQL'
CREATE ROLE unbreakable_app LOGIN PASSWORD :'app_pw';
CREATE ROLE keycloak        LOGIN PASSWORD :'kc_pw';
CREATE ROLE openfga         LOGIN PASSWORD :'fga_pw';

CREATE DATABASE unbreakable;
CREATE DATABASE keycloak OWNER keycloak;
CREATE DATABASE openfga  OWNER openfga;

-- Nobody connects to a database that is not theirs.
REVOKE ALL ON DATABASE unbreakable, keycloak, openfga FROM PUBLIC;
GRANT CONNECT ON DATABASE unbreakable TO unbreakable_app;
GRANT CONNECT ON DATABASE keycloak    TO keycloak;
GRANT CONNECT ON DATABASE openfga     TO openfga;
SQL

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname unbreakable <<'SQL'
REVOKE ALL ON SCHEMA public FROM PUBLIC;

-- The server stores only what it needs: identities (OIDC subject + username) and ciphertext.
CREATE TABLE users (
  sub        text PRIMARY KEY CHECK (sub ~ '^[A-Za-z0-9-]{1,64}$'),
  username   text NOT NULL UNIQUE CHECK (username ~ '^[a-z0-9._-]{3,64}$'),
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE messages (
  id            uuid PRIMARY KEY,
  sender_sub    text NOT NULL REFERENCES users(sub),
  recipient_sub text NOT NULL REFERENCES users(sub),
  line_number   integer NOT NULL CHECK (line_number BETWEEN 1 AND 100000),
  ciphertext    text NOT NULL CHECK (ciphertext ~ '^[A-Z0-9_]{1,200}$'),  -- never plaintext
  mac           text NOT NULL CHECK (mac ~ '^[0-9a-f]{64}$'),             -- HMAC-SHA256 tag
  created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX messages_recipient_idx ON messages (recipient_sub);
CREATE INDEX messages_sender_idx    ON messages (sender_sub);
-- One-time pad: a codebook line may be used only once per conversation, in either direction (no two-time pad).
-- Insert-only register (the API cannot delete from it), so deleting a message does not free its line.
-- Found by the AI agent review (finding F1): the client-side check alone is per browser.
CREATE TABLE used_lines (
  pair_lo     text NOT NULL,
  pair_hi     text NOT NULL,
  line_number integer NOT NULL CHECK (line_number BETWEEN 1 AND 100000),
  used_at     timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (pair_lo, pair_hi, line_number),
  CHECK (pair_lo <= pair_hi)
);

-- Least privilege for the API: no DDL, no UPDATE on messages (messages are immutable), no TRUNCATE.
GRANT USAGE ON SCHEMA public TO unbreakable_app;
GRANT SELECT, INSERT ON users TO unbreakable_app;
GRANT UPDATE (username) ON users TO unbreakable_app;
GRANT SELECT, INSERT, DELETE ON messages TO unbreakable_app;
GRANT SELECT, INSERT ON used_lines TO unbreakable_app;   -- no DELETE: a used line stays used
SQL
