package store

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/p1ngu/rmm/internal/models"
)

// L4RoutineDispatchBinding adds an exact owner-issued grant to the normal
// reviewed release path. It cannot authorize new script content.
type L4RoutineDispatchBinding struct {
	GrantID string
	Scope L4GrantScope
	ScriptID string
	ReleaseHash string
}

func ValidateL4RoutineJob(j *models.Job, b L4RoutineDispatchBinding) error {
	if j == nil || strings.TrimSpace(b.GrantID)=="" || !b.Scope.valid() ||
		j.AgentID!=b.Scope.DeviceID || j.CreatedBy!=b.Scope.Principal ||
		j.Type!=models.JobRunScript || j.Autonomy!=models.AutonomyPreapproved ||
		j.ScriptID==nil || *j.ScriptID!=b.ScriptID || b.ScriptID=="" ||
		len(b.ReleaseHash)!=64 || len(j.Variables)!=0 {
		return fmt.Errorf("invalid L4 routine binding")
	}
	return nil
}

func (s *Store) WithL4RoutineDispatch(ctx context.Context,j *models.Job,b L4RoutineDispatchBinding,send func()bool,scopeRevision ...time.Time)(bool,error) {
	if err:=ValidateL4RoutineJob(j,b);err!=nil{return false,err}
	return s.withAutonomousDispatch(ctx,j,b.ReleaseHash,send,nil,&b,nil,scopeRevision...)
}

func lockL4RoutineGrant(ctx context.Context,tx pgx.Tx,b L4RoutineDispatchBinding) error {
	if err:=lockL4Environment(ctx,tx,b.Scope);err!=nil{return err}
	g,err:=scanL4Grant(tx.QueryRow(ctx,l4GrantSelect+
		" WHERE id=$1 AND principal=$2 AND device_id=$3 AND environment=$4 FOR SHARE",
		b.GrantID,b.Scope.Principal,b.Scope.DeviceID,b.Scope.Environment))
	if err!=nil{return fmt.Errorf("L4 routine grant unavailable: %w",err)}
	var now time.Time
	if err:=tx.QueryRow(ctx,"SELECT clock_timestamp()").Scan(&now);err!=nil{return err}
	if g.RevokedAt!=nil || !now.Before(g.ExpiresAt) || !g.Operations["released_routine"] ||
		g.ScriptID!=b.ScriptID || g.ScriptSHA256!=b.ReleaseHash {
		return fmt.Errorf("L4 routine grant inactive or routine mismatch")
	}
	return nil
}
