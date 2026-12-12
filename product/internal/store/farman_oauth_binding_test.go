package store

import (
    "context"
    "os"
    "testing"
    "time"
    "github.com/p1ngu/rmm/internal/models"
)
func TestFarmanOAuthResourceClientBindingIntegration(t *testing.T) {
    db:=os.Getenv("RMM_TEST_DATABASE_URL")
    if db=="" {t.Skip("RMM_TEST_DATABASE_URL is not set")}
    ctx,cancel:=context.WithTimeout(context.Background(),30*time.Second);defer cancel()
    st:=newIsolatedStore(t,"farman_oauth_binding",db)
    if err:=st.CreateOAuthClient(ctx,"client-a","A",[]string{"https://client.test/cb"});err!=nil {t.Fatal(err)}
    if err:=st.CreateOAuthClient(ctx,"client-b","B",[]string{"https://client.test/cb"});err!=nil {t.Fatal(err)}
    u,err:=st.CreateUser(ctx,"farman-binding","synthetic-password-hash",models.RoleTech);if err!=nil {t.Fatal(err)}
    resource:="https://mcp.farman.test/mcp"
    other:="https://other.test/mcp"
    now:=time.Now()
    if err:=st.CreateOAuthCode(ctx,"code","client-a",u.ID,"https://client.test/cb","challenge","mcp",now.Add(time.Minute),resource);err!=nil {t.Fatal(err)}
    if _,_,_,_,_,ok,err:=st.ConsumeOAuthCode(ctx,"code",other);ok||err!=nil {t.Fatal("wrong resource consumed code")}
    if _,_,_,_,_,ok,err:=st.ConsumeOAuthCode(ctx,"code",resource);!ok||err!=nil {t.Fatalf("right resource code: %v %v",ok,err)}
    if _,_,_,_,_,ok,err:=st.ConsumeOAuthCode(ctx,"code",resource);ok||err!=nil {t.Fatal("replayed code accepted")}
    refresh:="refresh"
    if err:=st.CreateOAuthToken(ctx,"access",&refresh,"client-a",u.ID,"mcp",now.Add(time.Hour),now.Add(24*time.Hour),resource);err!=nil {t.Fatal(err)}
    for _,aud:=range []string{"",other} {
        if _,_,ok,err:=st.OAuthTokenPrincipal(ctx,"access",aud);ok||err!=nil {t.Fatal("wrong audience access accepted")}
    }
    if _,_,ok,err:=st.OAuthTokenPrincipal(ctx,"access",resource);!ok||err!=nil {t.Fatal("correct audience denied")}
    for _,bad:=range [][2]string{{"client-b",resource},{"client-a",other},{"",resource}} {
        if _,_,_,ok,err:=st.ConsumeOAuthRefreshBound(ctx,refresh,bad[0],bad[1]);ok||err!=nil {t.Fatal("wrong binding refresh accepted")}
    }
    if c,_,_,ok,err:=st.ConsumeOAuthRefreshBound(ctx,refresh,"client-a",resource);!ok||err!=nil||c!="client-a" {t.Fatalf("correct refresh denied: %v %v",ok,err)}
    if _,_,_,ok,err:=st.ConsumeOAuthRefreshBound(ctx,refresh,"client-a",resource);ok||err!=nil {t.Fatal("replayed refresh accepted")}
    if _,_,ok,err:=st.OAuthTokenPrincipal(ctx,"access",resource);ok||err!=nil {t.Fatal("old access survived rotation")}
}
