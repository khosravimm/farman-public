package store

import (
    "context"
    "os"
    "testing"
    "time"

    "github.com/google/uuid"
    "github.com/p1ngu/rmm/internal/models"
)

func TestFarmanL4IdentityGrantIssuance(t *testing.T) {
    url:=os.Getenv("RMM_TEST_DATABASE_URL");if url==""{t.Skip("database required")}
    ctx,cancel:=context.WithTimeout(context.Background(),30*time.Second);defer cancel()
    st:=newIsolatedStore(t,"l4_identity_issue",url)
    agent,err:=st.CreateAgent(ctx,"issue-fixture","linux","amd64","test","token",nil,nil);if err!=nil{t.Fatal(err)}
    recipient,err:=st.CreateUserWithScopes(ctx,"recipient","hash",models.RoleTech,nil);if err!=nil{t.Fatal(err)}
    admin,err:=st.CreateUserWithScopes(ctx,"native-admin","hash",models.RoleAdmin,nil);if err!=nil{t.Fatal(err)}
    owner:=admin.ID
    issue:=func(who string,ttl int)(L4GrantStatus,error){return st.IssueL4IdentityGrant(ctx,agent.ID,who,owner,ttl)}
    if _,err=issue(recipient.ID,30);err==nil{t.Fatal("restricted device accepted")}
    if _,err=st.SetL4Environment(ctx,agent.ID,"lab",owner);err!=nil{t.Fatal(err)}
    if _,err=issue(recipient.ID,30);err==nil{t.Fatal("disabled L4 device accepted")}
    if _,err=st.SetL4Enabled(ctx,agent.ID,true,owner);err!=nil{t.Fatal(err)}
    if _,err=st.IssueL4IdentityGrant(ctx,agent.ID,owner,"mcp:"+owner,30);err==nil{t.Fatal("MCP principal accepted as issuer")}
    own,err:=issue(owner,30);if err!=nil||own.Status!="active"||!own.Operations["observe_identity"]{t.Fatalf("native admin to its MCP principal: %+v %v",own,err)}
    ownScope:=L4GrantScope{Principal:"mcp:"+owner,DeviceID:agent.ID,Environment:"lab"}
    if ok,err:=st.RevokeL4GrantAudited(ctx,own.ID,ownScope,owner);err!=nil||!ok{t.Fatal(ok,err)}
    if _,err=issue(uuid.NewString(),30);err==nil{t.Fatal("unknown user accepted")}
    if _,err=issue(recipient.ID,1441);err==nil{t.Fatal("invalid ttl accepted")}
    g,err:=issue(recipient.ID,30);if err!=nil{t.Fatal(err)}
    if g.Environment!="lab"||len(g.Operations)!=1||!g.Operations["observe_identity"]||g.Status!="active"{t.Fatalf("bad grant %+v",g)}
    if _,err=issue(recipient.ID,30);err==nil{t.Fatal("duplicate active grant")}
    scope:=L4GrantScope{Principal:"mcp:"+recipient.ID,DeviceID:agent.ID,Environment:"lab"}
    if ok,err:=st.RevokeL4GrantAudited(ctx,g.ID,scope,owner);err!=nil||!ok{t.Fatal(ok,err)}
    _,err=st.pool.Exec(ctx,`ALTER TABLE audit_log ADD CONSTRAINT l4_issue_fail CHECK(action <> 'farman.l4.grant.issue_identity') NOT VALID`)
    if err!=nil{t.Fatal(err)}
    if _,err=issue(recipient.ID,30);err==nil{t.Fatal("audit failure ignored")}
    rows,_,err:=st.ListL4GrantStatuses(ctx,scope.Principal,scope.DeviceID)
    if err!=nil||len(rows)!=1||rows[0].Status!="revoked"{t.Fatalf("rollback: %+v %v",rows,err)}
}
