package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/p1ngu/rmm/internal/models"
	"github.com/p1ngu/rmm/internal/protocol"
	workspace "github.com/p1ngu/rmm/internal/farmanworkspace"
)

// L4DirectDispatchBinding is server-derived from the authenticated OAuth
// client, delegated user principal and exact device. It is never model input.
type L4DirectDispatchBinding struct {
	GrantID  string
	Scope    L4GrantScope
	ClientID string
}

func ValidateL4DirectJob(j *models.Job, b L4DirectDispatchBinding) error {
 if j == nil || strings.TrimSpace(b.GrantID)=="" || strings.TrimSpace(b.ClientID)=="" || !b.Scope.valid() ||
  j.CreatedBy!=b.Scope.Principal || j.AgentID!=b.Scope.DeviceID ||
  j.Autonomy!=models.AutonomyDirect || j.ScriptID!=nil || j.BatchID!=nil ||
  len(j.Params)!=0 || len(j.Variables)!=0 || strings.TrimSpace(j.Script)=="" {
  return fmt.Errorf("invalid L4 direct binding")
 }
 switch j.Type {
 case models.JobRunScript:
  if !models.SupportedShell(j.Shell) { return fmt.Errorf("invalid L4 direct script") }
 case protocol.JobTypeWorkspaceAction:
  if j.Shell!="" { return fmt.Errorf("native file action cannot execute a shell") }
  var action workspace.Action
  if json.Unmarshal([]byte(j.Script),&action)!=nil || workspace.ValidateAction(action)!=nil {
   return fmt.Errorf("invalid L4 native workspace action")
  }
 default:
  return fmt.Errorf("unsupported L4 direct job type")
 }
 return nil
}

func (s *Store) WithL4DirectDispatch(ctx context.Context, j *models.Job, b L4DirectDispatchBinding, send func() bool, scopeRevision ...time.Time) (bool, error) {
	if err := ValidateL4DirectJob(j, b); err != nil {
		return false, err
	}
	return s.withAutonomousDispatch(ctx, j, "", send, nil, nil, &b, scopeRevision...)
}

func lockL4DirectGrant(ctx context.Context, tx pgx.Tx, b L4DirectDispatchBinding) error {
	if err := lockL4Environment(ctx, tx, b.Scope); err != nil {
		return err
	}
	g, err := scanL4Grant(tx.QueryRow(ctx, l4GrantSelect+
		" WHERE id=$1 AND principal=$2 AND device_id=$3 AND environment=$4 AND client_id=$5 FOR SHARE",
		b.GrantID, b.Scope.Principal, b.Scope.DeviceID, b.Scope.Environment, b.ClientID))
	if err != nil {
		return fmt.Errorf("L4 direct grant unavailable: %w", err)
	}
	var now time.Time
	if err := tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		return err
	}
	if g.RevokedAt != nil || !now.Before(g.ExpiresAt) || !g.Operations["direct_execute"] || g.ClientID != b.ClientID {
		return fmt.Errorf("L4 direct grant inactive or operation denied")
	}
	var clientStatus string
	if err := tx.QueryRow(ctx, `SELECT status FROM oauth_clients WHERE client_id=$1 FOR SHARE`, b.ClientID).Scan(&clientStatus); err != nil {
		return fmt.Errorf("L4 MCP client unavailable: %w", err)
	}
	if clientStatus != OAuthClientApproved {
		return fmt.Errorf("L4 MCP client is not approved")
	}
	userID := strings.TrimPrefix(b.Scope.Principal, "mcp:")
	parsed, err := uuid.Parse(userID)
	if err != nil || parsed.String() != userID {
		return fmt.Errorf("invalid L4 user principal")
	}
	// Scope is authorization, not presentation metadata. Hold the shared
	// user-scope lock through send so a completed scope revocation always wins
	// over a command that has not yet crossed the dispatch boundary.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock_shared(hashtext('user-scope:' || $1))`, userID); err != nil {
		return err
	}
	var allowed bool
	if err := tx.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM agents WHERE id=$2) AND (
			NOT EXISTS (SELECT 1 FROM user_scopes WHERE user_id=$1)
			OR EXISTS (
				SELECT 1 FROM user_scopes us WHERE us.user_id=$1 AND (
					(us.scope_type='agent'  AND us.scope_id=$2) OR
					(us.scope_type='group'  AND us.scope_id=(SELECT group_id FROM agents WHERE id=$2)) OR
					(us.scope_type='site'   AND us.scope_id=(SELECT site_id FROM agents WHERE id=$2)) OR
					(us.scope_type='client' AND us.scope_id=(
						SELECT s.client_id FROM agents a JOIN sites s ON s.id=a.site_id WHERE a.id=$2
					))
				)
			)
		)`, userID, b.Scope.DeviceID).Scan(&allowed); err != nil {
		return err
	}
	if !allowed {
		return fmt.Errorf("L4 user scope no longer permits device")
	}
	var active bool
	if err := tx.QueryRow(ctx, `SELECT disabled_at IS NULL FROM users WHERE id=$1 FOR SHARE`, userID).Scan(&active); err != nil {
		return fmt.Errorf("L4 user unavailable: %w", err)
	}
	if !active {
		return fmt.Errorf("L4 user is disabled")
	}
	return nil
}
