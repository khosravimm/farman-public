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

// L4GrantRecord is the persisted, bounded authorization record. These methods
// are storage primitives, not authorization endpoints.
type L4GrantRecord struct {
 ID, Principal, DeviceID, ClientID, Environment string
 ExpiresAt time.Time
 RevokedAt *time.Time
 Operations map[string]bool
 ScriptID, ScriptSHA256 string
}

func (s *Store) GetL4Grant(ctx context.Context,id string) (L4GrantRecord,error) {
 return scanL4Grant(s.pool.QueryRow(ctx,l4GrantSelect+" WHERE id=$1",id))
}

const l4GrantSelect = `SELECT id,principal,device_id,client_id,environment,expires_at,revoked_at,operations,script_id,script_sha256 FROM farman_l4_grants`

func scanL4Grant(row pgx.Row) (L4GrantRecord,error) {
 var g L4GrantRecord
 var ops []byte
 err:=row.Scan(&g.ID,&g.Principal,&g.DeviceID,&g.ClientID,&g.Environment,&g.ExpiresAt,&g.RevokedAt,&ops,&g.ScriptID,&g.ScriptSHA256)
 if errors.Is(err,pgx.ErrNoRows){return L4GrantRecord{},ErrNotFound}
 if err!=nil{return L4GrantRecord{},err}
 if err=json.Unmarshal(ops,&g.Operations);err!=nil{return L4GrantRecord{},err}
 return g,nil
}

// RevokeL4Grant is monotonic and uses the database clock. Caller must have
// separately authorized the administrator. No capability is granted here.
func (s *Store) RevokeL4Grant(ctx context.Context,id string) (bool,error) {
 if strings.TrimSpace(id)=="" {return false,fmt.Errorf("missing grant identifier")}
 tag,err:=s.pool.Exec(ctx,`UPDATE farman_l4_grants SET revoked_at=clock_timestamp() WHERE id=$1 AND revoked_at IS NULL`,id)
 if err!=nil{return false,err}
 return tag.RowsAffected()==1,nil
}


// ListL4Grants returns bounded records for an already authorized scope.
// This adapter must not be exposed as an unscoped public endpoint.
func (s *Store) ListL4Grants(ctx context.Context, principal, deviceID string) ([]L4GrantRecord,error) {
 if strings.TrimSpace(principal)=="" || strings.TrimSpace(deviceID)=="" {return nil,fmt.Errorf("missing grant scope")}
 rows,err:=s.pool.Query(ctx,l4GrantSelect+" WHERE principal=$1 AND device_id=$2 ORDER BY created_at DESC,id LIMIT 200",principal,deviceID)
 if err!=nil{return nil,err}
 defer rows.Close()
 out:=[]L4GrantRecord{}
 for rows.Next(){g,err:=scanL4Grant(rows);if err!=nil{return nil,err};out=append(out,g)}
 return out,rows.Err()
}

// L4GrantScope is the exact authorization boundary for grant management.
// It must be constructed from independently authorized native context.
type L4GrantScope struct {
	Principal, DeviceID, Environment string
}

func (scope L4GrantScope) valid() bool {
	return strings.TrimSpace(scope.Principal) != "" &&
		strings.TrimSpace(scope.DeviceID) != "" &&
		(scope.Environment == "lab" || scope.Environment == "development")
}

// GetScopedL4Grant returns metadata only, including inactive grants, without
// revealing whether an identifier exists outside the authorized scope.
func (s *Store) GetScopedL4Grant(ctx context.Context, id string, scope L4GrantScope) (L4GrantRecord, error) {
	if strings.TrimSpace(id) == "" || !scope.valid() {
		return L4GrantRecord{}, fmt.Errorf("missing or invalid grant scope")
	}
	return scanL4Grant(s.pool.QueryRow(ctx, l4GrantSelect+
		" WHERE id=$1 AND principal=$2 AND device_id=$3 AND environment=$4",
		id, scope.Principal, scope.DeviceID, scope.Environment))
}

// RevokeScopedL4Grant applies scope and monotonic revocation atomically in
// PostgreSQL. False intentionally does not distinguish missing, out-of-scope,
// or already revoked records. Native administrator authorization is required.
func (s *Store) RevokeScopedL4Grant(ctx context.Context, id string, scope L4GrantScope) (bool, error) {
	if strings.TrimSpace(id) == "" || !scope.valid() {
		return false, fmt.Errorf("missing or invalid grant scope")
	}
	tag, err := s.pool.Exec(ctx, `UPDATE farman_l4_grants SET revoked_at=clock_timestamp()
		WHERE id=$1 AND principal=$2 AND device_id=$3 AND environment=$4 AND revoked_at IS NULL`,
		id, scope.Principal, scope.DeviceID, scope.Environment)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// RevokeL4GrantAudited is the owner administration mutation. The native
// authorization boundary must validate the actor before calling it.
// Revocation and its append-only audit event commit together.
func (s *Store) RevokeL4GrantAudited(ctx context.Context, id string, scope L4GrantScope, actor string) (bool, error) {
	if strings.TrimSpace(actor) == "" || actor == "unknown" {
		return false, fmt.Errorf("missing audit actor")
	}
	var revoked bool
	err := s.InConfigTransaction(ctx, func(tx *Store) error {
		ok, err := tx.RevokeScopedL4Grant(ctx, id, scope)
		if err != nil || !ok {
			return err
		}
		detail, err := json.Marshal(map[string]string{
			"principal": scope.Principal, "device_id": scope.DeviceID,
			"environment": scope.Environment, "decision": "revoked",
		})
		if err != nil {
			return err
		}
		if err := tx.AddAudit(ctx, actor, "farman.l4.grant.revoke", id, detail); err != nil {
			return err
		}
		revoked = true
		return nil
	})
	if err != nil {
		return false, err
	}
	return revoked, nil
}
