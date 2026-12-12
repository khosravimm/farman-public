package store

import (
    "context"
    "encoding/json"
    "errors"
    "fmt"
    "strings"
    "time"

    "github.com/jackc/pgx/v5"
)

// L4EnvironmentStatus is an administrative classification, not a grant or
// evidence of effective operating-system privilege.
type L4EnvironmentStatus struct {
    Environment string `json:"environment"`
    Assigned bool `json:"assigned"`
    Stale bool `json:"stale"`
    L4Enabled bool `json:"l4_enabled"`
    AssignedAt *time.Time `json:"assigned_at,omitempty"`
}

func validL4Environment(env string) bool {
    return env == "restricted" || env == "lab" || env == "development"
}

func (s *Store) GetL4Environment(ctx context.Context, deviceID string) (L4EnvironmentStatus, error) {
    var out L4EnvironmentStatus
    var env *string
    var revoked, enabled bool
    err := s.pool.QueryRow(ctx, `SELECT e.environment,e.assigned_at,
        COALESCE(e.site_snapshot <> COALESCE(a.site_id::text,'') OR
            e.group_snapshot <> COALESCE(a.group_id::text,'') OR
            e.scope_snapshot IS DISTINCT FROM a.monitoring_scope_since,false),
        a.revoked_at IS NOT NULL, COALESCE(e.l4_enabled,false)
        FROM agents a LEFT JOIN farman_l4_environments e ON e.device_id=a.id
        WHERE a.id=$1`,deviceID).Scan(&env,&out.AssignedAt,&out.Stale,&revoked,&enabled)
    if errors.Is(err,pgx.ErrNoRows) { return out,ErrNotFound }
    if err!=nil { return out,err }
    out.Environment="restricted"
    out.Assigned=env!=nil
    if revoked {out.Stale=true}
    if env!=nil && !out.Stale {out.Environment=*env}
    out.L4Enabled=enabled && out.Assigned && !out.Stale && (out.Environment=="lab"||out.Environment=="development")
    return out,nil
}

// SetL4Environment records an explicit classification by a native human
// administrator. A changed or stale classification invalidates all old
// grants in the same transaction. It never issues grants.
func (s *Store) SetL4Environment(ctx context.Context, deviceID, env, actor string) (L4EnvironmentStatus,error) {
    if !validL4Environment(env) || strings.TrimSpace(actor)=="" || actor=="unknown" || actor=="api" {
        return L4EnvironmentStatus{},fmt.Errorf("invalid environment or actor")
    }
    var out L4EnvironmentStatus
    err:=s.InConfigTransaction(ctx,func(tx *Store)error{
        var site,group string
        var revision time.Time
        var revoked bool
        err:=tx.pool.QueryRow(ctx,`SELECT COALESCE(site_id::text,''),COALESCE(group_id::text,''),
            monitoring_scope_since,revoked_at IS NOT NULL FROM agents WHERE id=$1 FOR UPDATE`,deviceID).Scan(&site,&group,&revision,&revoked)
        if errors.Is(err,pgx.ErrNoRows) {return ErrNotFound}
        if err!=nil {return err}
        if revoked {return ErrConflict}
        previous,err:=tx.GetL4Environment(ctx,deviceID)
        if err!=nil {return err}
        if previous.Assigned && !previous.Stale && previous.Environment==env {
            out=previous
            return nil
        }
        var assigned time.Time
        err=tx.pool.QueryRow(ctx,`INSERT INTO farman_l4_environments(device_id,environment,site_snapshot,group_snapshot,scope_snapshot,assigned_by)
            VALUES ($1,$2,$3,$4,$5,$6)
            ON CONFLICT(device_id) DO UPDATE SET environment=EXCLUDED.environment,
            site_snapshot=EXCLUDED.site_snapshot,group_snapshot=EXCLUDED.group_snapshot,
            scope_snapshot=EXCLUDED.scope_snapshot,assigned_by=EXCLUDED.assigned_by,assigned_at=clock_timestamp(),l4_enabled=false
            RETURNING assigned_at`,deviceID,env,site,group,revision,actor).Scan(&assigned)
        if err!=nil {return err}
        tag,err:=tx.pool.Exec(ctx,`UPDATE farman_l4_grants SET revoked_at=clock_timestamp()
            WHERE device_id=$1 AND revoked_at IS NULL`,deviceID)
        if err!=nil {return err}
        detail,err:=json.Marshal(map[string]any{"previous":previous.Environment,"environment":env,"revoked_grants":tag.RowsAffected(),"stale":previous.Stale})
        if err!=nil{return err}
        if err=tx.AddAudit(ctx,actor,"farman.l4.environment.set",deviceID,detail);err!=nil{return err}
        out=L4EnvironmentStatus{Environment:env,Assigned:true,AssignedAt:&assigned}
        return nil
    })
    if err!=nil{return L4EnvironmentStatus{},err}
    return out,nil
}

// Lock native device state before classification and then grant. An owner
// change or device move cannot finish before an older snapshot sends.
func lockL4Environment(ctx context.Context,tx pgx.Tx,scope L4GrantScope) error {
    var site,group string
    var revision time.Time
    var revoked bool
    err:=tx.QueryRow(ctx,`SELECT COALESCE(site_id::text,''),COALESCE(group_id::text,''),
        monitoring_scope_since,revoked_at IS NOT NULL FROM agents WHERE id=$1 FOR SHARE`,scope.DeviceID).Scan(&site,&group,&revision,&revoked)
    if err!=nil{return fmt.Errorf("L4 device unavailable: %w",err)}
    if revoked{return fmt.Errorf("L4 device revoked")}
    var env,snapSite,snapGroup string
    var enabled bool
    var snapRevision time.Time
    err=tx.QueryRow(ctx,`SELECT environment,site_snapshot,group_snapshot,scope_snapshot,l4_enabled
        FROM farman_l4_environments WHERE device_id=$1 FOR SHARE`,scope.DeviceID).Scan(&env,&snapSite,&snapGroup,&snapRevision,&enabled)
    if err!=nil{return fmt.Errorf("L4 environment unavailable: %w",err)}
    if !enabled {return fmt.Errorf("L4 is disabled on this device")}
    if env!=scope.Environment || site!=snapSite || group!=snapGroup || !revision.Equal(snapRevision) {
        return fmt.Errorf("L4 environment restricted or stale")
    }
    return nil
}

 // SetL4Enabled is an owner-controlled gate, not an authorization grant.
 // Disable blocks new L4 dispatches after this transaction completes. It does
 // not cancel an in-flight job or restore expired/revoked grants on enable.
func (s *Store) SetL4Enabled(ctx context.Context, deviceID string, enabled bool, actor string) (L4EnvironmentStatus,error) {
    if strings.TrimSpace(actor)=="" || actor=="unknown" || actor=="api" {
        return L4EnvironmentStatus{},fmt.Errorf("invalid actor")
    }
    var out L4EnvironmentStatus
    err:=s.InConfigTransaction(ctx,func(tx *Store)error{
        var id string
        if err:=tx.pool.QueryRow(ctx,`SELECT id::text FROM agents WHERE id=$1 FOR UPDATE`,deviceID).Scan(&id);err!=nil{return configLockError(err)}
        previous,err:=tx.GetL4Environment(ctx,deviceID)
        if err!=nil{return err}
        if enabled && (!previous.Assigned||previous.Stale||(previous.Environment!="lab"&&previous.Environment!="development")){return ErrConflict}
        tag,err:=tx.pool.Exec(ctx,`UPDATE farman_l4_environments SET l4_enabled=$2 WHERE device_id=$1 AND l4_enabled IS DISTINCT FROM $2`,deviceID,enabled)
        if err!=nil{return err}
        if tag.RowsAffected()>0 {
            detail,err:=json.Marshal(map[string]any{"enabled":enabled,"environment":previous.Environment})
            if err!=nil{return err}
            if err=tx.AddAudit(ctx,actor,"farman.l4.enabled.set",deviceID,detail);err!=nil{return err}
        }
        out,err=tx.GetL4Environment(ctx,deviceID)
        return err
    })
    if err!=nil{return L4EnvironmentStatus{},err}
    return out,nil
}
