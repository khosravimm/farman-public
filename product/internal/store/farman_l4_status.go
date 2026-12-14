package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// L4GrantStatus is intentionally metadata-only: no routine body, hash,
// endpoint credentials, or execution capability is returned.
type L4GrantStatus struct {
	ID          string          `json:"id"`
	ClientID    string          `json:"client_id,omitempty"`
	Environment string          `json:"environment"`
	ScriptID string `json:"script_id,omitempty"`
	Operations  map[string]bool `json:"operations"`
	ExpiresAt   time.Time       `json:"expires_at"`
	RevokedAt   *time.Time      `json:"revoked_at,omitempty"`
	Status      string          `json:"status"`
}

// ListL4GrantStatuses is an informational snapshot. It is not an authorization
// decision. The caller must enforce native administrator and device access.
func (s *Store) ListL4GrantStatuses(ctx context.Context, principal, deviceID string) ([]L4GrantStatus, bool, error) {
	if strings.TrimSpace(principal) == "" || strings.TrimSpace(deviceID) == "" {
		return nil, false, fmt.Errorf("missing grant scope")
	}
	rows, err := s.pool.Query(ctx, `SELECT id,client_id,environment,operations,expires_at,revoked_at,script_id,
		CASE WHEN revoked_at IS NOT NULL THEN 'revoked'
		     WHEN expires_at <= statement_timestamp() THEN 'expired'
		     ELSE 'active' END
		FROM farman_l4_grants WHERE principal=$1 AND device_id=$2
		ORDER BY created_at DESC,id LIMIT 201`, principal, deviceID)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	out := make([]L4GrantStatus, 0)
	for rows.Next() {
		var g L4GrantStatus
		var ops []byte
		if err := rows.Scan(&g.ID, &g.ClientID, &g.Environment, &ops, &g.ExpiresAt, &g.RevokedAt, &g.ScriptID, &g.Status); err != nil {
			return nil, false, err
		}
		if err := json.Unmarshal(ops, &g.Operations); err != nil {
			return nil, false, err
		}
		out = append(out, g)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	if len(out) > 200 {
		return out[:200], true, nil
	}
	return out, false, nil
}
