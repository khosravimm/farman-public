package store

import (
 "context"
 "encoding/json"
 "fmt"
 "os"
 "testing"
 "time"
 "database/sql"

 _ "github.com/jackc/pgx/v5/stdlib"
)

// This validates the proposed registry schema against real PostgreSQL in an
// isolated schema. It does not modify the live product database.
func TestFarmanL4RegistrySchema(t *testing.T) {
 u:=os.Getenv("RMM_TEST_DATABASE_URL")
 if u=="" { t.Skip("RMM_TEST_DATABASE_URL is not set") }
 ctx,cancel:=context.WithTimeout(context.Background(),30*time.Second)
 defer cancel()
 db,err:=sql.Open("pgx",u)
 if err!=nil{t.Fatal(err)}
 defer db.Close()
 tx,err:=db.BeginTx(ctx,nil)
 if err!=nil{t.Fatal(err)}
 defer tx.Rollback()
 schema:=fmt.Sprintf("l4_candidate_%d",time.Now().UnixNano())
 if _,err=tx.ExecContext(ctx,"CREATE SCHEMA "+schema);err!=nil{t.Fatal(err)}
 if _,err=tx.ExecContext(ctx,"SET LOCAL search_path TO "+schema);err!=nil{t.Fatal(err)}
 ddl,err:=os.ReadFile("../../../extensions/privilegedprofile/schema.sql")
 if err!=nil{t.Fatal(err)}
 if _,err=tx.ExecContext(ctx,string(ddl));err!=nil{t.Fatal(err)}
 ops,_:=json.Marshal(map[string]bool{"observe_identity":true})
 if _,err=tx.ExecContext(ctx,`INSERT INTO farman_l4_grants(id,principal,device_id,environment,expires_at,operations)
 VALUES ('g1','p1','d1','lab',clock_timestamp()+interval '1 hour',$1::jsonb)`,string(ops));err!=nil{t.Fatal(err)}
 var active bool
 if err=tx.QueryRowContext(ctx,`SELECT revoked_at IS NULL AND expires_at>clock_timestamp() FROM farman_l4_grants WHERE id='g1'`).Scan(&active);err!=nil||!active{t.Fatalf("grant inactive: %v",err)}
 if _,err=tx.ExecContext(ctx,`UPDATE farman_l4_grants SET revoked_at=clock_timestamp() WHERE id='g1' AND revoked_at IS NULL`);err!=nil{t.Fatal(err)}
 if err=tx.QueryRowContext(ctx,`SELECT revoked_at IS NULL FROM farman_l4_grants WHERE id='g1'`).Scan(&active);err!=nil||active{t.Fatalf("revocation not persisted in transaction: %v",err)}
 result,err:=tx.ExecContext(ctx,`UPDATE farman_l4_grants SET revoked_at=clock_timestamp() WHERE id='g1' AND revoked_at IS NULL`)
 if err!=nil{t.Fatal(err)}
 if n,err:=result.RowsAffected();err!=nil||n!=0{t.Fatalf("duplicate revocation: %d %v",n,err)}
}
