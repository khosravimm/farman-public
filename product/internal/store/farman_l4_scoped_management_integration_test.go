package store

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"
)

func TestFarmanL4ScopedGrantManagement(t *testing.T) {
	u := os.Getenv("RMM_TEST_DATABASE_URL")
	if u == "" {
		t.Skip("RMM_TEST_DATABASE_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	st := newIsolatedStore(t, "l4_scoped_management", u)
	_, err := st.pool.Exec(ctx, `INSERT INTO farman_l4_grants(id,principal,device_id,environment,expires_at,operations)
		VALUES ('scoped-g1','p1','d1','lab',clock_timestamp()+interval '1 hour','{"observe_identity":true}'::jsonb),
		       ('scoped-g2','p1','d1','development',clock_timestamp()+interval '1 hour','{"observe_identity":true}'::jsonb)`)
	if err != nil {
		t.Fatal(err)
	}
	scope := L4GrantScope{Principal: "p1", DeviceID: "d1", Environment: "lab"}
	for _, wrong := range []L4GrantScope{
		{Principal: "p2", DeviceID: "d1", Environment: "lab"},
		{Principal: "p1", DeviceID: "d2", Environment: "lab"},
		{Principal: "p1", DeviceID: "d1", Environment: "development"},
	} {
		if _, err := st.GetScopedL4Grant(ctx, "scoped-g1", wrong); !errors.Is(err, ErrNotFound) {
			t.Fatalf("cross-scope read: %v", err)
		}
		if ok, err := st.RevokeScopedL4Grant(ctx, "scoped-g1", wrong); err != nil || ok {
			t.Fatalf("cross-scope revoke: %v %v", ok, err)
		}
	}
	if _, err := st.GetScopedL4Grant(ctx, "scoped-g1", L4GrantScope{}); err == nil {
		t.Fatal("empty scope accepted")
	}
	if _, err := st.RevokeScopedL4Grant(ctx, "scoped-g1", L4GrantScope{}); err == nil {
		t.Fatal("empty scope accepted")
	}
	g, err := st.GetScopedL4Grant(ctx, "scoped-g1", scope)
	if err != nil || g.ID != "scoped-g1" || g.RevokedAt != nil {
		t.Fatalf("scoped read: %+v %v", g, err)
	}
	type result struct { ok bool; err error }
	results := make(chan result, 8)
	for i := 0; i < cap(results); i++ {
		go func() {
			ok, err := st.RevokeScopedL4Grant(ctx, "scoped-g1", scope)
			results <- result{ok, err}
		}()
	}
	wins := 0
	for i := 0; i < cap(results); i++ {
		r := <-results
		if r.err != nil {
			t.Error(r.err)
		}
		if r.ok {
			wins++
		}
	}
	if wins != 1 {
		t.Fatalf("expected exactly one revocation, got %d", wins)
	}
	g, err = st.GetScopedL4Grant(ctx, "scoped-g1", scope)
	if err != nil || g.RevokedAt == nil {
		t.Fatalf("revocation not persisted: %+v %v", g, err)
	}
	other, err := st.GetScopedL4Grant(ctx, "scoped-g2", L4GrantScope{Principal:"p1", DeviceID:"d1", Environment:"development"})
	if err != nil || other.RevokedAt != nil {
		t.Fatalf("unrelated scope modified: %+v %v", other, err)
	}
}
