package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/p1ngu/rmm/internal/ai"
	"github.com/p1ngu/rmm/internal/auth"
	"github.com/p1ngu/rmm/internal/config"
	"github.com/p1ngu/rmm/internal/hub"
	"github.com/p1ngu/rmm/internal/jobs"
	"github.com/p1ngu/rmm/internal/models"
	"github.com/p1ngu/rmm/internal/remote"
	"github.com/p1ngu/rmm/internal/store"
	"github.com/p1ngu/rmm/internal/store/storetest"
)

func TestFarmanL4DirectGrantAPI(t *testing.T) {
	url := os.Getenv("RMM_TEST_DATABASE_URL")
	if url == "" { t.Skip("database required") }
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	st, _ := storetest.NewSchemaWithURL(t, "api_l4_direct", url)
	cfg := &config.Config{
		APIRateLimit: 100000,
		SettingsEncryptionKey: "synthetic-l4-direct",
		AdminToken: "synthetic-static-admin-token",
	}
	h := hub.New()
	js := jobs.New(st, h).WithSettings(cfg)
	chat := ai.NewEngine(ai.NewClient("", "", ""), st, nil, nil, cfg)
	handler := New(cfg, st, h, js, remote.NewManager(st, h, "", "", "", false, false), remote.NewRelay(), chat, nil, nil).Router()

	owner, err := st.CreateUserWithScopes(ctx, "direct-api-owner-"+uuid.NewString(), "hash", models.RoleAdmin, nil)
	if err != nil { t.Fatal(err) }
	recipient, err := st.CreateUserWithScopes(ctx, "direct-api-recipient-"+uuid.NewString(), "hash", models.RoleTech, nil)
	if err != nil { t.Fatal(err) }
	ownerToken := auth.NewToken()
	if err := st.CreateSession(ctx, owner.ID, auth.Hash(ownerToken), time.Now().Add(time.Hour)); err != nil { t.Fatal(err) }

	agent, err := st.CreateAgent(ctx, "direct-api-agent", "linux", "amd64", "0.13.3-farman.6", "direct-api-token", nil, nil)
	if err != nil { t.Fatal(err) }
	if _, err := st.SetL4Environment(ctx, agent.ID, "lab", owner.ID); err != nil { t.Fatal(err) }
	if _, err := st.SetL4Enabled(ctx, agent.ID, true, owner.ID); err != nil { t.Fatal(err) }

	approvedClientID := uuid.NewString()
	if err := st.CreateOAuthClientWithStatus(ctx, approvedClientID, "Approved direct client", []string{"https://example.invalid/callback"}, store.OAuthClientApproved); err != nil {
		t.Fatal(err)
	}
	pendingClientID := uuid.NewString()
	if err := st.CreateOAuthClientWithStatus(ctx, pendingClientID, "Pending direct client", []string{"https://example.invalid/pending"}, store.OAuthClientPending); err != nil {
		t.Fatal(err)
	}

	path := "/api/devices/" + agent.ID + "/l4-grants/direct"
	call := func(token, body string, want int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.RemoteAddr = "198.51.100.8:1234"
		req.Header.Set("Content-Type", "application/json")
		if token != "" { req.Header.Set("Authorization", "Bearer "+token) }
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("direct grant status=%d want=%d body=%s", rec.Code, want, rec.Body.String())
		}
		return rec
	}
	body := func(clientID string, ttl int) string {
		raw, err := json.Marshal(map[string]any{
			"user_id": recipient.ID, "client_id": clientID, "ttl_minutes": ttl,
		})
		if err != nil { t.Fatal(err) }
		return string(raw)
	}

	call("", body(approvedClientID, 30), http.StatusUnauthorized)
	call(cfg.AdminToken, body(approvedClientID, 30), http.StatusForbidden)
	call(ownerToken, body(approvedClientID, 0), http.StatusBadRequest)
	call(ownerToken, body(pendingClientID, 30), http.StatusConflict)
	call(ownerToken, `{"user_id":"`+recipient.ID+`","client_id":"not-a-client","ttl_minutes":30}`, http.StatusBadRequest)
	call(ownerToken, `{"user_id":"`+recipient.ID+`","client_id":"`+approvedClientID+`","ttl_minutes":30,"grant_id":"manual"}`, http.StatusBadRequest)

	rec := call(ownerToken, body(approvedClientID, 30), http.StatusCreated)
	var grant store.L4GrantStatus
	if err := json.Unmarshal(rec.Body.Bytes(), &grant); err != nil { t.Fatal(err) }
	if grant.ID == "" || grant.ClientID != approvedClientID || !grant.Operations["direct_execute"] || grant.Status != "active" {
		t.Fatalf("unexpected direct grant response: %+v", grant)
	}
	call(ownerToken, body(approvedClientID, 30), http.StatusConflict)

	grants, _, err := st.ListL4GrantStatuses(ctx, "mcp:"+recipient.ID, agent.ID)
	if err != nil { t.Fatal(err) }
	if len(grants) != 1 || grants[0].ID != grant.ID || grants[0].ClientID != approvedClientID {
		t.Fatalf("stored direct grant mismatch: %+v", grants)
	}
	entries, _, err := st.ListAudit(ctx, store.AuditFilter{Action: "farman.l4.grant.issue_direct", Target: grant.ID})
	if err != nil { t.Fatal(err) }
	if len(entries) != 1 || entries[0].Actor != owner.ID {
		t.Fatalf("direct grant audit mismatch: %+v", entries)
	}
}
