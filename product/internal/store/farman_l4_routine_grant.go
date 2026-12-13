package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/p1ngu/rmm/internal/autonomy"
)

// IssueL4ReleasedRoutineGrant records the exact, already reviewed release.
// Native permissions remain independent. No content or parameters are supplied
// by the issuer, and secret-bearing variable bindings are not admitted.
// The native human administrator may delegate this exact release to the MCP
// principal of the same account. MCP itself cannot issue grants.
func (s *Store) IssueL4ReleasedRoutineGrant(ctx context.Context,deviceID,userID,scriptID,actor string,ttlMinutes int)(L4GrantStatus,error) {
	uid,err:=uuid.Parse(userID)
	if err!=nil||uid.String()!=userID{return L4GrantStatus{},fmt.Errorf("invalid recipient")}
	if _,err:=uuid.Parse(actor);err!=nil{return L4GrantStatus{},fmt.Errorf("native administrator required")}
	sid,err:=uuid.Parse(scriptID)
	if err!=nil||sid.String()!=scriptID||ttlMinutes<1||ttlMinutes>1440{return L4GrantStatus{},fmt.Errorf("invalid routine or lifetime")}
	principal:="mcp:"+userID
	var out L4GrantStatus
	err=s.InConfigTransaction(ctx,func(tx *Store)error{
		// Lock reviewed script before device, matching routine dispatch.
		sc,err:=scanScript(tx.pool.QueryRow(ctx,`SELECT `+scriptCols+` FROM scripts WHERE id=$1 FOR SHARE`,scriptID))
		if err!=nil{return configLockError(err)}
		if sc.Pending||!sc.AIReleaseCurrent()||len(sc.Variables)!=0{return ErrConflict}
		if err:=autonomy.CheckRelease(sc);err!=nil{return ErrConflict}
		var locked string
		if err:=tx.pool.QueryRow(ctx,`SELECT id::text FROM agents WHERE id=$1 FOR UPDATE`,deviceID).Scan(&locked);err!=nil{return configLockError(err)}
		var active bool
		if err:=tx.pool.QueryRow(ctx,`SELECT disabled_at IS NULL FROM users WHERE id=$1 FOR SHARE`,userID).Scan(&active);err!=nil{return configLockError(err)}
		if !active{return ErrConflict}
		status,err:=tx.GetL4Environment(ctx,deviceID)
		if err!=nil{return err}
		scope:=L4GrantScope{Principal:principal,DeviceID:deviceID,Environment:status.Environment}
		if !scope.valid()||!status.Assigned||status.Stale||!status.L4Enabled{return ErrConflict}
		var exists bool
		if err:=tx.pool.QueryRow(ctx,`SELECT EXISTS(SELECT 1 FROM farman_l4_grants WHERE principal=$1 AND device_id=$2
			AND environment=$3 AND script_id=$4 AND script_sha256=$5 AND revoked_at IS NULL
			AND expires_at>clock_timestamp() AND operations ? 'released_routine')`,principal,deviceID,status.Environment,scriptID,sc.AIReleasedHash).Scan(&exists);err!=nil{return err}
		if exists{return ErrConflict}
		id:=uuid.NewString()
		var expiry time.Time
		err=tx.pool.QueryRow(ctx,`INSERT INTO farman_l4_grants(id,principal,device_id,environment,expires_at,operations,script_id,script_sha256)
			VALUES($1,$2,$3,$4,clock_timestamp()+make_interval(mins=>$5),'{"released_routine":true}',$6,$7)
			RETURNING expires_at`,id,principal,deviceID,status.Environment,ttlMinutes,scriptID,sc.AIReleasedHash).Scan(&expiry)
		if err!=nil{return err}
		detail,err:=json.Marshal(map[string]any{"principal":principal,"device_id":deviceID,"environment":status.Environment,"operation":"released_routine","script_id":scriptID,"expires_at":expiry})
		if err!=nil{return err}
		if err:=tx.AddAudit(ctx,actor,"farman.l4.grant.issue_routine",id,detail);err!=nil{return err}
		out=L4GrantStatus{ID:id,Environment:status.Environment,Operations:map[string]bool{"released_routine":true},ScriptID:scriptID,ExpiresAt:expiry,Status:"active"}
		return nil
	})
	if err!=nil{return L4GrantStatus{},err}
	return out,nil
}
