-- Bind direct L4 authority to both the delegated user principal and the
-- registered OAuth MCP application. Access tokens rotate; client_id is durable.
ALTER TABLE farman_l4_grants
    ADD COLUMN IF NOT EXISTS client_id text NOT NULL DEFAULT '';

-- The jobs table still carries the autonomy constraint introduced by
-- migration 026. Direct L4 jobs are a distinct audited autonomy reason.
ALTER TABLE jobs
    DROP CONSTRAINT IF EXISTS jobs_autonomy_check;
ALTER TABLE jobs
    ADD CONSTRAINT jobs_autonomy_check
    CHECK (autonomy IN ('', 'query', 'preapproved', 'direct'));

ALTER TABLE farman_l4_grants
    DROP CONSTRAINT IF EXISTS farman_l4_grants_operations_check;

ALTER TABLE farman_l4_grants
    ADD CONSTRAINT farman_l4_grants_operations_check CHECK (
        jsonb_typeof(operations) = 'object'
        AND operations <> '{}'::jsonb
        AND operations - ARRAY['observe_identity','released_routine','direct_execute'] = '{}'::jsonb
        AND (NOT operations ? 'observe_identity' OR operations->'observe_identity' = 'true'::jsonb)
        AND (NOT operations ? 'released_routine' OR operations->'released_routine' = 'true'::jsonb)
        AND (NOT operations ? 'direct_execute' OR operations->'direct_execute' = 'true'::jsonb)
    );

ALTER TABLE farman_l4_grants
    ADD CONSTRAINT farman_l4_grants_direct_client_check
    CHECK (NOT operations ? 'direct_execute' OR length(client_id) > 0);

CREATE INDEX IF NOT EXISTS farman_l4_grants_direct_scope_idx
    ON farman_l4_grants (principal, client_id, device_id)
    WHERE revoked_at IS NULL AND operations ? 'direct_execute';
