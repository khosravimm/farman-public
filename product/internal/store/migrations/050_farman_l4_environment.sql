-- Explicit, administrator-recorded classification. No device is classified
-- automatically and no grant or operating-system privilege is created.
CREATE TABLE IF NOT EXISTS farman_l4_environments (
    device_id uuid PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
    environment text NOT NULL CHECK (environment IN ('restricted','lab','development')),
    site_snapshot text NOT NULL,
    group_snapshot text NOT NULL,
    scope_snapshot timestamptz NOT NULL,
    assigned_by text NOT NULL CHECK (length(assigned_by)>0),
    assigned_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
