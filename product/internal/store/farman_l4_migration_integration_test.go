package store

import (
 "context"
 "os"
 "testing"
 "time"
)

func TestFarmanL4MigrationIntegration(t *testing.T) {
 u:=os.Getenv("RMM_TEST_DATABASE_URL")
 if u=="" {t.Skip("RMM_TEST_DATABASE_URL is not set")}
 ctx,cancel:=context.WithTimeout(context.Background(),30*time.Second)
 defer cancel()
 st:=newIsolatedStore(t,"farman_l4_migration",u)
 var exists bool
 if err:=st.pool.QueryRow(ctx,"SELECT to_regclass('farman_l4_grants') IS NOT NULL").Scan(&exists);err!=nil||!exists{t.Fatalf("migration 049 missing: %v",err)}
 if err:=st.pool.QueryRow(ctx,"SELECT to_regclass('farman_l4_environments') IS NOT NULL").Scan(&exists);err!=nil||!exists{t.Fatalf("migration 050 missing: %v",err)}
 if err:=st.Migrate(ctx);err!=nil{t.Fatalf("migration not repeatable: %v",err)}
 var count int
 if err:=st.pool.QueryRow(ctx,"SELECT count(*) FROM farman_l4_environments").Scan(&count);err!=nil||count!=0{t.Fatalf("migration must not classify devices: %d %v",count,err)}
 if err:=st.pool.QueryRow(ctx,"SELECT count(*) FROM farman_l4_grants").Scan(&count);err!=nil||count!=0{t.Fatalf("migration must not create grants: %d %v",count,err)}
}
