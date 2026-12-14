package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/p1ngu/rmm/internal/models"
	"github.com/p1ngu/rmm/internal/protocol"
)

// L4IdentityDispatchBinding must come from trusted native authorization,
// including independent verification of the endpoint's lab/development scope.
// It is not a client input or a new native permission.
type L4IdentityDispatchBinding struct {
	GrantID string
	Scope   L4GrantScope
}

func ValidateL4IdentityJob(j *models.Job, b L4IdentityDispatchBinding) error {
	if j == nil || strings.TrimSpace(b.GrantID) == "" || !b.Scope.valid() ||
		j.CreatedBy != b.Scope.Principal || j.AgentID != b.Scope.DeviceID ||
		j.Type != models.JobDeviceQuery || j.Autonomy != models.AutonomyQuery ||
		j.ScriptID != nil || j.Shell != "" || len(j.Params) != 0 || len(j.Variables) != 0 {
		return fmt.Errorf("invalid L4 identity binding")
	}
	var req protocol.DeviceQueryRequest
	if err := json.Unmarshal([]byte(j.Script), &req); err != nil ||
		req.Query != protocol.DeviceQuerySystem || len(req.Params) != 0 {
		return fmt.Errorf("L4 identity observation requires the fixed system query")
	}
	return nil
}

// WithL4IdentityDispatch uses the same native pause and dispatch transaction.
// It is restricted to the existing read-only system query.
func (s *Store) WithL4IdentityDispatch(ctx context.Context, j *models.Job, b L4IdentityDispatchBinding, send func() bool, scopeRevision ...time.Time) (bool, error) {
	if err := ValidateL4IdentityJob(j, b); err != nil {
		return false, err
	}
	return s.withAutonomousDispatch(ctx, j, "", send, &b, nil, nil, scopeRevision...)
}

func lockL4IdentityGrant(ctx context.Context, tx pgx.Tx, b L4IdentityDispatchBinding) error {
	if err := lockL4Environment(ctx, tx, b.Scope); err != nil { return err }
	g, err := scanL4Grant(tx.QueryRow(ctx, l4GrantSelect+
		" WHERE id=$1 AND principal=$2 AND device_id=$3 AND environment=$4 FOR SHARE",
		b.GrantID, b.Scope.Principal, b.Scope.DeviceID, b.Scope.Environment))
	if err != nil {
		return fmt.Errorf("L4 identity grant unavailable: %w", err)
	}
	// Check the database clock after acquiring the row lock. A revocation
	// update cannot complete while the lock is held through the final send.
	var now time.Time
	if err := tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		return err
	}
	if g.RevokedAt != nil || !now.Before(g.ExpiresAt) || !g.Operations["observe_identity"] {
		return fmt.Errorf("L4 identity grant inactive or operation denied")
	}
	return nil
}
