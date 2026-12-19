CREATE TABLE IF NOT EXISTS rb_sessions (id text PRIMARY KEY, token text NOT NULL, login text NOT NULL, expires bigint NOT NULL);
CREATE TABLE IF NOT EXISTS rb_reports (id bigserial PRIMARY KEY, repo_id bigint NOT NULL, repo text NOT NULL, sha text NOT NULL, findings text NOT NULL, created_at timestamptz DEFAULT now(), UNIQUE(repo_id,sha));
CREATE TABLE IF NOT EXISTS rb_deliveries (id text PRIMARY KEY, created_at timestamptz DEFAULT now());
