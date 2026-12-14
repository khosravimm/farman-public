package store

import (
	"context"
	"encoding/json"
	"fmt"
 "slices"
	"strings"
	"time"

	"github.com/google/uuid"
)

// IssueL4DirectGrant delegates dynamic MCP execution to one durable OAuth
// application and one user principal on one explicitly enabled device.
// Native role/scope permissions and endpoint execution identity remain separate.
func (s *Store) IssueL4DirectGrant(ctx context.Context, deviceID, userID, clientID, actor string, ttlMinutes int) (L4GrantStatus, error) {
	uid, err := uuid.Parse(userID)
	if err != nil || uid.String() != userID {
		return L4GrantStatus{}, fmt.Errorf("invalid recipient")
	}
	cid, err := uuid.Parse(clientID)
	if err != nil || cid.String() != clientID {
		return L4GrantStatus{}, fmt.Errorf("invalid MCP client")
	}
	if _, err := uuid.Parse(actor); err != nil {
		return L4GrantStatus{}, fmt.Errorf("native administrator required")
	}
	if ttlMinutes < 1 || ttlMinutes > 1440 {
		return L4GrantStatus{}, fmt.Errorf("invalid lifetime")
	}
	principal := "mcp:" + userID
	var out L4GrantStatus
	err = s.InConfigTransaction(ctx, func(tx *Store) error {
		var locked string
		if err := tx.pool.QueryRow(ctx, `SELECT id::text FROM agents WHERE id=$1 FOR UPDATE`, deviceID).Scan(&locked); err != nil {
			return configLockError(err)
		}
		var userActive bool
		if err := tx.pool.QueryRow(ctx, `SELECT disabled_at IS NULL FROM users WHERE id=$1 FOR SHARE`, userID).Scan(&userActive); err != nil {
			return configLockError(err)
		}
		if !userActive {
			return ErrConflict
		}
		// Native IAM scope remains authoritative. Serialize issuance with scope
		// replacement so an out-of-scope principal cannot receive a grant from
		// an older snapshot that completed after the scope change.
		if _, err := tx.pool.Exec(ctx, `SELECT pg_advisory_xact_lock_shared(hashtext('user-scope:' || $1))`, userID); err != nil {
			return err
		}
		allowed, err := tx.AgentAllowedForUser(ctx, userID, deviceID)
		if err != nil {
			return err
		}
		if !allowed {
			return ErrConflict
		}
		var clientStatus string
		if err := tx.pool.QueryRow(ctx, `SELECT status FROM oauth_clients WHERE client_id=$1 FOR SHARE`, clientID).Scan(&clientStatus); err != nil {
			return configLockError(err)
		}
		if clientStatus != OAuthClientApproved {
			return ErrConflict
		}
		status, err := tx.GetL4Environment(ctx, deviceID)
		if err != nil {
			return err
		}
		scope := L4GrantScope{Principal: principal, DeviceID: deviceID, Environment: status.Environment}
		if !scope.valid() || status.Stale || !status.Assigned || !status.L4Enabled {
			return ErrConflict
		}
		var exists bool
		if err = tx.pool.QueryRow(ctx, `SELECT EXISTS(
			SELECT 1 FROM farman_l4_grants
			WHERE principal=$1 AND device_id=$2 AND client_id=$3 AND environment=$4
			  AND revoked_at IS NULL AND expires_at>clock_timestamp()
			  AND operations ? 'direct_execute')`,
			principal, deviceID, clientID, status.Environment).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return ErrConflict
		}
		id := uuid.NewString()
		var expiry time.Time
		err = tx.pool.QueryRow(ctx, `INSERT INTO farman_l4_grants
			(id,principal,device_id,client_id,environment,expires_at,operations)
			VALUES($1,$2,$3,$4,$5,clock_timestamp()+make_interval(mins=>$6),'{"direct_execute":true}')
			RETURNING expires_at`,
			id, principal, deviceID, clientID, status.Environment, ttlMinutes).Scan(&expiry)
		if err != nil {
			return err
		}
		detail, err := json.Marshal(map[string]any{
			"principal": principal, "client_id": clientID, "device_id": deviceID,
			"environment": status.Environment, "operation": "direct_execute", "expires_at": expiry,
		})
		if err != nil {
			return err
		}
		if err = tx.AddAudit(ctx, actor, "farman.l4.grant.issue_direct", id, detail); err != nil {
			return err
		}
		out = L4GrantStatus{
			ID: id, ClientID: clientID, Environment: status.Environment,
			Operations: map[string]bool{"direct_execute": true},
			ExpiresAt: expiry, Status: "active",
		}
		return nil
	})
	if err != nil {
		return L4GrantStatus{}, err
	}
	return out, nil
}

// ResolveL4DirectGrant finds the current grant for the authenticated
// principal+OAuth client+device. Callers do not provide grant ids manually.
func (s *Store) ResolveL4DirectGrant(ctx context.Context, principal, clientID, deviceID string) (L4GrantRecord, error) {
	if strings.TrimSpace(principal) == "" || strings.TrimSpace(clientID) == "" || strings.TrimSpace(deviceID) == "" {
		return L4GrantRecord{}, fmt.Errorf("missing L4 direct scope")
	}
	env, err := s.GetL4Environment(ctx, deviceID)
	if err != nil {
		return L4GrantRecord{}, err
	}
	if !env.Assigned || env.Stale || !env.L4Enabled || (env.Environment != "lab" && env.Environment != "development") {
		return L4GrantRecord{}, ErrNotFound
	}
 // Persistent owner choices are authoritative if configured.
 // Unconfigured installations keep their legacy direct-grant semantics.
 users,e:=s.GetSimpleL4Users(ctx)
 if e!=nil{return L4GrantRecord{},e}
 if users.Configured{
  userID:=strings.TrimPrefix(principal,"mcp:")
  if principal!="mcp:"+userID||!slices.Contains(users.UserIDs,userID){return L4GrantRecord{},ErrNotFound}
  p,e:=s.GetSimpleL4Device(ctx,deviceID)
  if e!=nil{return L4GrantRecord{},e}
  if !p.Configured||!p.Enabled||(!p.Unlimited&&(p.ExpiresAt==nil||!time.Now().Before(*p.ExpiresAt))){return L4GrantRecord{},ErrNotFound}
 }
 grant,e:=scanL4Grant(s.pool.QueryRow(ctx,l4GrantSelect+`
   WHERE principal=$1 AND device_id=$2 AND client_id=$3 AND environment=$4
    AND revoked_at IS NULL AND expires_at>clock_timestamp()
    AND operations ? 'direct_execute'
   ORDER BY created_at DESC,id LIMIT 1`,
   principal,deviceID,clientID,env.Environment))
 if e==nil{return grant,nil}
 if e!=ErrNotFound{return L4GrantRecord{},e}
 if !users.Configured{return L4GrantRecord{},ErrNotFound}
 return s.MintSimpleL4DirectGrant(ctx,principal,clientID,deviceID)
}
