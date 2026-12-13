package store

import (
    "context"
    "encoding/json"
    "fmt"
    "time"

    "github.com/google/uuid"
)

// IssueL4IdentityGrant records only the existing read-only identity operation.
// It cannot grant native permissions, execute a job, or bind a routine.
// The caller must already have authenticated a native human administrator.
// That session may delegate to the MCP principal of the same account.
func (s *Store) IssueL4IdentityGrant(ctx context.Context, deviceID, userID, actor string, ttlMinutes int) (L4GrantStatus,error) {
    uid,err:=uuid.Parse(userID)
    if err!=nil||uid.String()!=userID{return L4GrantStatus{},fmt.Errorf("invalid recipient")}
    if _,err:=uuid.Parse(actor);err!=nil{return L4GrantStatus{},fmt.Errorf("native administrator required")}
    if ttlMinutes<1||ttlMinutes>1440{return L4GrantStatus{},fmt.Errorf("invalid lifetime")}
    principal:="mcp:"+userID
    var out L4GrantStatus
    err=s.InConfigTransaction(ctx,func(tx *Store)error{
        // Serialize issuance with administrative classification changes.
        var locked string
        if err:=tx.pool.QueryRow(ctx,`SELECT id::text FROM agents WHERE id=$1 FOR UPDATE`,deviceID).Scan(&locked);err!=nil{return configLockError(err)}
        var active bool
        if err:=tx.pool.QueryRow(ctx,`SELECT disabled_at IS NULL FROM users WHERE id=$1 FOR SHARE`,userID).Scan(&active);err!=nil{return configLockError(err)}
        if !active{return ErrConflict}
        status,err:=tx.GetL4Environment(ctx,deviceID)
        if err!=nil{return err}
        scope:=L4GrantScope{Principal:principal,DeviceID:deviceID,Environment:status.Environment}
        if !scope.valid()||status.Stale||!status.Assigned||!status.L4Enabled{return ErrConflict}
        var exists bool
        if err=tx.pool.QueryRow(ctx,`SELECT EXISTS(SELECT 1 FROM farman_l4_grants WHERE principal=$1 AND device_id=$2
            AND environment=$3 AND revoked_at IS NULL AND expires_at>clock_timestamp() AND operations ? 'observe_identity')`,
            principal,deviceID,status.Environment).Scan(&exists);err!=nil{return err}
        if exists{return ErrConflict}
        id:=uuid.NewString()
        var expiry time.Time
        err=tx.pool.QueryRow(ctx,`INSERT INTO farman_l4_grants(id,principal,device_id,environment,expires_at,operations)
            VALUES($1,$2,$3,$4,clock_timestamp()+make_interval(mins=>$5),'{"observe_identity":true}')
            RETURNING expires_at`,id,principal,deviceID,status.Environment,ttlMinutes).Scan(&expiry)
        if err!=nil{return err}
        detail,err:=json.Marshal(map[string]any{"principal":principal,"device_id":deviceID,"environment":status.Environment,"operation":"observe_identity","expires_at":expiry})
        if err!=nil{return err}
        if err=tx.AddAudit(ctx,actor,"farman.l4.grant.issue_identity",id,detail);err!=nil{return err}
        out=L4GrantStatus{ID:id,Environment:status.Environment,Operations:map[string]bool{"observe_identity":true},ExpiresAt:expiry,Status:"active"}
        return nil
    })
    if err!=nil{return L4GrantStatus{},err}
    return out,nil
}
