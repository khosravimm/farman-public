-- Bind OAuth credentials to the canonical MCP resource; legacy rows remain unbound.
ALTER TABLE oauth_codes ADD COLUMN IF NOT EXISTS resource TEXT NOT NULL DEFAULT '';
ALTER TABLE oauth_tokens ADD COLUMN IF NOT EXISTS resource TEXT NOT NULL DEFAULT '';
