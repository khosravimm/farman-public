package store

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/p1ngu/rmm/internal/models"
)

func TestFarmanL4DirectGrantAndDispatchIntegration(t *testing.T) {
	url := os.Getenv("RMM_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("database required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	st := newIsolatedStore(t, "l4_direct", url)
	agent, err := st.CreateAgent(ctx, "l4-direct-fixture", "linux", "amd64", "0.13.3-farman.6", "token-direct", nil, nil)
	if err != nil { t.Fatal(err) }
	user, err := st.CreateUserWithScopes(ctx, "l4-direct-user", "hash", models.RoleAdmin, nil)
	if err != nil { t.Fatal(err) }
	admin, err := st.CreateUserWithScopes(ctx, "l4-direct-owner", "hash", models.RoleAdmin, nil)
	if err != nil { t.Fatal(err) }
	clientID := uuid.NewString()
	if err := st.CreateOAuthClientWithStatus(ctx, clientID, "REC-03 client", []string{"https://example.invalid/callback"}, OAuthClientApproved); err != nil {
		t.Fatal(err)
	}
	otherClientID := uuid.NewString()
	if err := st.CreateOAuthClientWithStatus(ctx, otherClientID, "other client", []string{"https://example.invalid/other"}, OAuthClientApproved); err != nil {
		t.Fatal(err)
	}

	if _, err := st.SetL4Environment(ctx, agent.ID, "lab", admin.ID); err != nil { t.Fatal(err) }
	if _, err := st.SetL4Enabled(ctx, agent.ID, true, admin.ID); err != nil { t.Fatal(err) }

	grant, err := st.IssueL4DirectGrant(ctx, agent.ID, user.ID, clientID, admin.ID, 30)
	if err != nil { t.Fatal(err) }
	if grant.Status != "active" || grant.ClientID != clientID || !grant.Operations["direct_execute"] {
		t.Fatalf("unexpected grant: %+v", grant)
	}
	if _, err := st.IssueL4DirectGrant(ctx, agent.ID, user.ID, clientID, admin.ID, 30); err == nil {
		t.Fatal("duplicate active direct grant accepted")
	}

	principal := "mcp:" + user.ID
	resolved, err := st.ResolveL4DirectGrant(ctx, principal, clientID, agent.ID)
	if err != nil { t.Fatal(err) }
	if resolved.ID != grant.ID || resolved.ClientID != clientID {
		t.Fatalf("resolved wrong grant: %+v", resolved)
	}
	if _, err := st.ResolveL4DirectGrant(ctx, principal, otherClientID, agent.ID); err == nil {
		t.Fatal("different OAuth client resolved the grant")
	}

	job := &models.Job{
		AgentID: agent.ID,
		Type: models.JobRunScript,
		Shell: models.ShellSh,
		Script: "printf REC03_DIRECT",
		Description: "REC-03 direct fixture",
		CreatedBy: principal,
		Autonomy: models.AutonomyDirect,
	}
	binding := L4DirectDispatchBinding{
		GrantID: grant.ID,
		ClientID: clientID,
		Scope: L4GrantScope{Principal: principal, DeviceID: agent.ID, Environment: "lab"},
	}
	sends := 0
	send := func() bool { sends++; return true }

	bad := binding
	bad.ClientID = otherClientID
	if sent, err := st.WithL4DirectDispatch(ctx, job, bad, send); err == nil || sent || sends != 0 {
		t.Fatalf("client mismatch dispatched: sent=%v err=%v sends=%d", sent, err, sends)
	}
	if sent, err := st.WithL4DirectDispatch(ctx, job, binding, send); err != nil || !sent || sends != 1 {
		t.Fatalf("valid direct dispatch: sent=%v err=%v sends=%d", sent, err, sends)
	}

	if err := st.UpsertAppSetting(ctx, "ai.autonomy_paused", "true", false); err != nil { t.Fatal(err) }
	if sent, err := st.WithL4DirectDispatch(ctx, job, binding, send); err == nil || sent || sends != 1 {
		t.Fatalf("paused direct dispatch: sent=%v err=%v sends=%d", sent, err, sends)
	}
	if err := st.UpsertAppSetting(ctx, "ai.autonomy_paused", "false", false); err != nil { t.Fatal(err) }

	entered, finish := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := st.WithL4DirectDispatch(ctx, job, binding, func() bool {
			close(entered)
			select {
			case <-finish:
			case <-ctx.Done():
			}
			return true
		})
		done <- err
	}()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	revoked := make(chan error, 1)
	go func() {
		_, err := st.RevokeScopedL4Grant(ctx, grant.ID, binding.Scope)
		revoked <- err
	}()
	select {
	case err := <-revoked:
		close(finish)
		t.Fatalf("revocation completed inside direct dispatch boundary: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(finish)
	if err := <-done; err != nil { t.Fatal(err) }
	if err := <-revoked; err != nil { t.Fatal(err) }

	if sent, err := st.WithL4DirectDispatch(ctx, job, binding, send); err == nil || sent {
		t.Fatalf("revoked direct grant dispatched: sent=%v err=%v", sent, err)
	}
	if _, err := st.ResolveL4DirectGrant(ctx, principal, clientID, agent.ID); err == nil {
		t.Fatal("revoked direct grant still resolves")
	}
}

func TestFarmanL4DirectScopeChangeLinearizesBeforeDispatch(t *testing.T) {
	url := os.Getenv("RMM_TEST_DATABASE_URL")
	if url == "" { t.Skip("database required") }
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	st := newIsolatedStore(t, "l4_direct_scope_race", url)
	agent, err := st.CreateAgent(ctx, "l4-scope-target", "linux", "amd64", "0.13.3-farman.6", "scope-target-token", nil, nil)
	if err != nil { t.Fatal(err) }
	other, err := st.CreateAgent(ctx, "l4-scope-other", "linux", "amd64", "0.13.3-farman.6", "scope-other-token", nil, nil)
	if err != nil { t.Fatal(err) }
	user, err := st.CreateUserWithScopes(ctx, "l4-scope-user", "hash", models.RoleAdmin, nil)
	if err != nil { t.Fatal(err) }
	admin, err := st.CreateUserWithScopes(ctx, "l4-scope-owner", "hash", models.RoleAdmin, nil)
	if err != nil { t.Fatal(err) }
	clientID := uuid.NewString()
	if err := st.CreateOAuthClientWithStatus(ctx, clientID, "Scope race client", []string{"https://example.invalid/scope"}, OAuthClientApproved); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SetL4Environment(ctx, agent.ID, "lab", admin.ID); err != nil { t.Fatal(err) }
	if _, err := st.SetL4Enabled(ctx, agent.ID, true, admin.ID); err != nil { t.Fatal(err) }
	grant, err := st.IssueL4DirectGrant(ctx, agent.ID, user.ID, clientID, admin.ID, 30)
	if err != nil { t.Fatal(err) }

	principal := "mcp:" + user.ID
	job := &models.Job{
		AgentID: agent.ID, Type: models.JobRunScript, Shell: models.ShellSh,
		Script: "printf SCOPE-RACE", Description: "scope race fixture",
		CreatedBy: principal, Autonomy: models.AutonomyDirect,
	}
	binding := L4DirectDispatchBinding{
		GrantID: grant.ID, ClientID: clientID,
		Scope: L4GrantScope{Principal: principal, DeviceID: agent.ID, Environment: "lab"},
	}

	entered, finish := make(chan struct{}), make(chan struct{})
	dispatchDone := make(chan error, 1)
	go func() {
		_, err := st.WithL4DirectDispatch(ctx, job, binding, func() bool {
			close(entered)
			select {
			case <-finish:
			case <-ctx.Done():
			}
			return true
		})
		dispatchDone <- err
	}()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}

	scopeDone := make(chan error, 1)
	go func() {
		scopeDone <- st.ReplaceUserScopes(ctx, user.ID, []models.UserScope{
			{ScopeType: models.ScopeAgent, ScopeID: other.ID},
		})
	}()
	select {
	case err := <-scopeDone:
		close(finish)
		t.Fatalf("scope change completed inside direct dispatch boundary: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(finish)
	if err := <-dispatchDone; err != nil { t.Fatal(err) }
	if err := <-scopeDone; err != nil { t.Fatal(err) }

	allowed, err := st.AgentAllowedForUser(ctx, user.ID, agent.ID)
	if err != nil { t.Fatal(err) }
	if allowed { t.Fatal("scope replacement still allows target device") }
	sends := 0
	if sent, err := st.WithL4DirectDispatch(ctx, job, binding, func() bool { sends++; return true }); err == nil || sent || sends != 0 {
		t.Fatalf("post-scope-revocation dispatch escaped: sent=%v err=%v sends=%d", sent, err, sends)
	}
}

func TestFarmanL4DirectGrantRequiresApprovedClientAndEnabledDevice(t *testing.T) {
	url := os.Getenv("RMM_TEST_DATABASE_URL")
	if url == "" { t.Skip("database required") }
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	st := newIsolatedStore(t, "l4_direct_issue_guards", url)
	agent, err := st.CreateAgent(ctx, "l4-direct-guards", "linux", "amd64", "0.13.3-farman.6", "token-guards", nil, nil)
	if err != nil { t.Fatal(err) }
	user, err := st.CreateUserWithScopes(ctx, "direct-guard-user", "hash", models.RoleAdmin, nil)
	if err != nil { t.Fatal(err) }
	admin, err := st.CreateUserWithScopes(ctx, "direct-guard-owner", "hash", models.RoleAdmin, nil)
	if err != nil { t.Fatal(err) }
	clientID := uuid.NewString()
	if err := st.CreateOAuthClientWithStatus(ctx, clientID, "pending direct client", []string{"https://example.invalid/callback"}, OAuthClientPending); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SetL4Environment(ctx, agent.ID, "lab", admin.ID); err != nil { t.Fatal(err) }
	if _, err := st.SetL4Enabled(ctx, agent.ID, true, admin.ID); err != nil { t.Fatal(err) }

	if _, err := st.IssueL4DirectGrant(ctx, agent.ID, user.ID, clientID, admin.ID, 30); err == nil {
		t.Fatal("pending OAuth client received direct grant")
	}
	if err := st.ApproveOAuthClient(ctx, clientID, admin.ID); err != nil { t.Fatal(err) }
	if _, err := st.SetL4Enabled(ctx, agent.ID, false, admin.ID); err != nil { t.Fatal(err) }
	if _, err := st.IssueL4DirectGrant(ctx, agent.ID, user.ID, clientID, admin.ID, 30); err == nil {
		t.Fatal("disabled L4 device received direct grant")
	}
	if _, err := st.SetL4Enabled(ctx, agent.ID, true, admin.ID); err != nil { t.Fatal(err) }
	other, err := st.CreateAgent(ctx, "l4-direct-other", "linux", "amd64", "0.13.3-farman.6", "token-other", nil, nil)
	if err != nil { t.Fatal(err) }
	if err := st.ReplaceUserScopes(ctx, user.ID, []models.UserScope{{ScopeType: models.ScopeAgent, ScopeID: other.ID}}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.IssueL4DirectGrant(ctx, agent.ID, user.ID, clientID, admin.ID, 30); err == nil {
		t.Fatal("out-of-scope user received direct grant")
	}
}
