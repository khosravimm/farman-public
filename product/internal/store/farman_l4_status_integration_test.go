package store

import (
	"context"
	"os"
	"testing"
	"time"
)

func TestFarmanL4GrantStatusIntegration(t *testing.T) {
	u := os.Getenv("RMM_TEST_DATABASE_URL")
	if u == "" {
		t.Skip("RMM_TEST_DATABASE_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	st := newIsolatedStore(t, "l4_status", u)
	_, err := st.pool.Exec(ctx, `INSERT INTO farman_l4_grants
		(id,principal,device_id,environment,created_at,expires_at,revoked_at,operations)
		VALUES
		('active','p1','d1','lab',now()-interval '2 hours',now()+interval '1 hour',NULL,'{"observe_identity":true}'),
		('expired','p1','d1','lab',now()-interval '2 hours',now()-interval '1 hour',NULL,'{"observe_identity":true}'),
		('revoked','p1','d1','development',now()-interval '2 hours',now()+interval '1 hour',now(),'{"observe_identity":true}'),
		('other-principal','p2','d1','lab',now()-interval '2 hours',now()+interval '1 hour',NULL,'{"observe_identity":true}'),
		('other-device','p1','d2','lab',now()-interval '2 hours',now()+interval '1 hour',NULL,'{"observe_identity":true}')`)
	if err != nil {
		t.Fatal(err)
	}
	grants, truncated, err := st.ListL4GrantStatuses(ctx, "p1", "d1")
	if err != nil || truncated || len(grants) != 3 {
		t.Fatalf("status list: %+v %v %v", grants, truncated, err)
	}
	for _, g := range grants {
		if g.ID != g.Status || !g.Operations["observe_identity"] {
			t.Fatalf("incorrect status or scope: %+v", g)
		}
	}
	if _, _, err := st.ListL4GrantStatuses(ctx, "", "d1"); err == nil {
		t.Fatal("missing principal accepted")
	}
	_, err = st.pool.Exec(ctx, `INSERT INTO farman_l4_grants(id,principal,device_id,environment,expires_at,operations)
		SELECT 'many-'||n,'many','d1','lab',now()+interval '1 hour','{"observe_identity":true}'::jsonb
		FROM generate_series(1,201) n`)
	if err != nil {
		t.Fatal(err)
	}
	grants, truncated, err = st.ListL4GrantStatuses(ctx, "many", "d1")
	if err != nil || !truncated || len(grants) != 200 {
		t.Fatalf("limit: %d %v %v", len(grants), truncated, err)
	}
}
