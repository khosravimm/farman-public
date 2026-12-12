-- Candidate schema; not applied to a live database.
-- Separate owner authorization and dispatch integration are mandatory.
CREATE TABLE IF NOT EXISTS farman_l4_grants (
 id text PRIMARY KEY CHECK (length(id) > 0),
 principal text NOT NULL CHECK (length(principal) > 0),
 device_id text NOT NULL CHECK (length(device_id) > 0),
 environment text NOT NULL CHECK (environment IN ('lab','development')),
 expires_at timestamptz NOT NULL,
 revoked_at timestamptz,
 operations jsonb NOT NULL CHECK (jsonb_typeof(operations) = 'object' AND operations <> '{}'::jsonb AND operations - ARRAY['observe_identity','released_routine'] = '{}'::jsonb AND (NOT operations ? 'observe_identity' OR operations->'observe_identity' = 'true'::jsonb) AND (NOT operations ? 'released_routine' OR operations->'released_routine' = 'true'::jsonb)),
 script_id text NOT NULL DEFAULT '',
 script_sha256 text NOT NULL DEFAULT '',
 created_at timestamptz NOT NULL DEFAULT now(),
 CHECK (expires_at > created_at),
 CHECK (revoked_at IS NULL OR revoked_at >= created_at),
 CHECK (NOT (operations ? 'released_routine') OR (length(script_id)>0 AND script_sha256 ~ '^[0-9a-f]{64}$'))
);
CREATE INDEX IF NOT EXISTS farman_l4_grants_scope_idx ON farman_l4_grants (principal,device_id) WHERE revoked_at IS NULL;
