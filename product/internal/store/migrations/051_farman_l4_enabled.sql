-- Device-local enable switch; existing devices remain disabled by default.
ALTER TABLE farman_l4_environments ADD COLUMN IF NOT EXISTS l4_enabled boolean NOT NULL DEFAULT false;
