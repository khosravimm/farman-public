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
	"github.com/jackc/pgx/v5"
	"github.com/p1ngu/rmm/internal/store/storetest"
	"github.com/p1ngu/rmm/internal/ai"
	"github.com/p1ngu/rmm/internal/auth"
	"github.com/p1ngu/rmm/internal/config"
	"github.com/p1ngu/rmm/internal/hub"
	"github.com/p1ngu/rmm/internal/jobs"
	"github.com/p1ngu/rmm/internal/models"
	"github.com/p1ngu/rmm/internal/remote"
)

func TestFarmanL4GrantStatusAPI(t *testing.T) {
	url := os.Getenv("RMM_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("database required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	st, fixtureURL := storetest.NewSchemaWithURL(t, "api_l4_revoke", url)
	must := func(err error) { t.Helper(); if err != nil { t.Fatal(err) } }
	must(st.Migrate(ctx))
	client, err := st.CreateClient(ctx, "l4-status-"+uuid.NewString())
	must(err)
	site, err := st.CreateSite(ctx, client.ID, "HQ")
	must(err)
	agent, err := st.CreateAgent(ctx, "l4-status-"+uuid.NewString(), "linux", "amd64", "0.13.3", "tok-"+uuid.NewString(), &site.ID, nil)
	must(err)
	h := hub.New()
	cfg := &config.Config{APIRateLimit: 100000, SettingsEncryptionKey: "synthetic-l4-status", AdminToken: "synthetic-static-admin-token"}
	js := jobs.New(st,h).WithSettings(cfg)
	chat := ai.NewEngine(ai.NewClient("","",""),st,nil,nil,cfg)
	handler := New(cfg,st,h,js,remote.NewManager(st,h,"","","",false,false),remote.NewRelay(),chat,nil,nil).Router()
	session := func(perms []string, scoped bool) string {
		t.Helper()
		name := "r_"+uuid.NewString()[:8]
		role, err := st.CreateRole(ctx,&models.Role{Key:name,Name:name,Permissions:perms})
		must(err)
		var scopes []models.UserScope
		if scoped {
			scopes = []models.UserScope{{ScopeType:models.ScopeClient,ScopeID:client.ID}}
		}
		u, err := st.CreateUserWithScopes(ctx,"u-"+uuid.NewString(),"hash",role.Key,scopes)
		must(err)
		token := auth.NewToken()
		must(st.CreateSession(ctx,u.ID,auth.Hash(token),time.Now().Add(time.Hour)))
		return token
	}
	full := []string{models.PermDevicesView,models.PermSettingsManage,models.PermUsersManage}
	owner := session(full,false)
	scoped := session(full,true)
	viewer := session([]string{models.PermDevicesView},false)
	path := "/api/devices/"+agent.ID+"/l4-grants"
	call := func(token,path string,want int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet,path,nil)
		r.RemoteAddr="198.51.100.5:1234"
		if token!="" { r.Header.Set("Authorization","Bearer "+token) }
		rec:=httptest.NewRecorder()
		handler.ServeHTTP(rec,r)
		if rec.Code!=want { t.Fatalf("GET %s: %d want %d: %s",path,rec.Code,want,rec.Body.String()) }
		return rec
	}
	revoke := func(token, grantID, body string, want int) {
		t.Helper()
		r:=httptest.NewRequest(http.MethodPost,path+"/"+grantID+"/revoke",strings.NewReader(body))
		r.RemoteAddr="198.51.100.5:1234"
		r.Header.Set("Content-Type","application/json")
		if token!="" { r.Header.Set("Authorization","Bearer "+token) }
		rec:=httptest.NewRecorder(); handler.ServeHTTP(rec,r)
		if rec.Code!=want {t.Fatalf("revoke: %d want %d: %s",rec.Code,want,rec.Body.String())}
	}
	valid := `{"principal":"p1","environment":"lab"}`
	revoke("","missing",valid,401)
	revoke(viewer,"missing",valid,403)
	revoke(scoped,"missing",valid,403)
	revoke(owner,"missing",`{"principal":"p1","environment":"production"}`,400)
	revoke(owner,"missing",`{"principal":"p1","environment":"lab","extra":true}`,400)
	revoke(owner,"missing",valid,404)
	call("",path+"?principal=p1",401)
	call(viewer,path+"?principal=p1",403)
	call(scoped,path+"?principal=p1",403)
	call(owner,path,400)
	res := call(owner,path+"?principal=p1",200)
	if res.Header().Get("Cache-Control")!="no-store" || !strings.Contains(res.Body.String(),`"grants":[]`) {
		t.Fatalf("invalid empty status response: %s",res.Body.String())
	}

    envPath:="/api/devices/"+agent.ID+"/l4-environment"
    envSet:=func(token,body string,want int)*httptest.ResponseRecorder{
        t.Helper()
        r:=httptest.NewRequest(http.MethodPut,envPath,strings.NewReader(body))
        r.RemoteAddr="198.51.100.5:1234";r.Header.Set("Content-Type","application/json")
        if token!=""{r.Header.Set("Authorization","Bearer "+token)}
        rec:=httptest.NewRecorder();handler.ServeHTTP(rec,r)
        if rec.Code!=want{t.Fatalf("environment PUT %d want %d: %s",rec.Code,want,rec.Body.String())}
        return rec
    }
    envBody:=`{"environment":"lab"}`
    call("",envPath,401);call(viewer,envPath,403);call(scoped,envPath,403)
    res=call(owner,envPath,200)
    if !strings.Contains(res.Body.String(),`"environment":"restricted"`){t.Fatal(res.Body.String())}
    envSet("",envBody,401);envSet(viewer,envBody,403);envSet(scoped,envBody,403)
    envSet(owner,`{"environment":"production"}`,400)
    envSet(owner,`{"environment":"lab","grant":true}`,400)
    envSet(owner,envBody,200)
    res=call(owner,envPath,200)
    if !strings.Contains(res.Body.String(),`"environment":"lab"`){t.Fatal(res.Body.String())}

    nativeAdmin,err:=st.CreateUserWithScopes(ctx,"l4-owner-"+uuid.NewString(),"hash",models.RoleAdmin,nil);must(err)
    adminToken:=auth.NewToken()
    must(st.CreateSession(ctx,nativeAdmin.ID,auth.Hash(adminToken),time.Now().Add(time.Hour)))
    group,err:=st.CreateGroup(ctx,"ops-group",&site.ID);must(err)
    must(st.SetAgentGroup(ctx,agent.ID,&group.ID))
    other,err:=st.CreateAgent(ctx,"ops-other-"+uuid.NewString(),"linux","amd64","0.13.3","tok-"+uuid.NewString(),&site.ID,nil);must(err)
    baseOps:="/api/config/farman-operational/"
    deviceOps:=baseOps+"device/"+agent.ID
    groupOps:=baseOps+"group/"+group.ID
    operational:=func(token,method,target,body string,want int){
        t.Helper()
        req:=httptest.NewRequest(method,target,strings.NewReader(body))
        req.RemoteAddr="198.51.100.5:1234";req.Header.Set("Content-Type","application/json")
        if token!=""{req.Header.Set("Authorization","Bearer "+token)}
        rec:=httptest.NewRecorder();handler.ServeHTTP(rec,req)
        if rec.Code!=want{t.Fatalf("operational policy: %d want %d: %s",rec.Code,want,rec.Body.String())}
    }
    limitsBody:=`{"autonomous_timeout_cap_seconds":0,"result_wait_seconds":45,"output_page_bytes":0}`
    for _,test:=range []struct{token string;status int}{{"",401},{viewer,403},{scoped,403},{owner,403},{cfg.AdminToken,403}}{
        operational(test.token,http.MethodPut,deviceOps,limitsBody,test.status)
    }
    operational(adminToken,http.MethodPut,deviceOps,`{"result_wait_seconds":0}`,400)
    operational(adminToken,http.MethodPut,groupOps,limitsBody,200)
    if res:=call(adminToken,deviceOps,200);!strings.Contains(res.Body.String(),`"source":"group"`){t.Fatal(res.Body.String())}
    operational(adminToken,http.MethodPut,deviceOps,`{"autonomous_timeout_cap_seconds":300,"result_wait_seconds":15,"output_page_bytes":4096}`,200)
    if res:=call(adminToken,deviceOps,200);!strings.Contains(res.Body.String(),`"source":"device"`)||!strings.Contains(res.Body.String(),`"autonomous_timeout_cap_seconds":300`){t.Fatal(res.Body.String())}
    if res:=call(adminToken,baseOps+"device/"+other.ID,200);!strings.Contains(res.Body.String(),`"source":"default"`){t.Fatal(res.Body.String())}
    operational(adminToken,http.MethodDelete,deviceOps,"",200)
    if res:=call(adminToken,deviceOps,200);!strings.Contains(res.Body.String(),`"source":"group"`){t.Fatal(res.Body.String())}
    operational(adminToken,http.MethodDelete,groupOps,"",200)
    if res:=call(adminToken,deviceOps,200);!strings.Contains(res.Body.String(),`"source":"default"`){t.Fatal(res.Body.String())}
    recipient,err:=st.CreateUserWithScopes(ctx,"l4-recipient-"+uuid.NewString(),"hash",models.RoleTech,nil);must(err)
    issue:=func(token,body string,want int)*httptest.ResponseRecorder{
        t.Helper()
        r:=httptest.NewRequest(http.MethodPost,path+"/identity",strings.NewReader(body))
        r.RemoteAddr="198.51.100.5:1234";r.Header.Set("Content-Type","application/json")
        if token!=""{r.Header.Set("Authorization","Bearer "+token)}
        rec:=httptest.NewRecorder();handler.ServeHTTP(rec,r)
        if rec.Code!=want{t.Fatalf("identity issue: %d want %d: %s",rec.Code,want,rec.Body.String())}
        return rec
    }
    issueBody:=func(uid string,ttl int)string{
        b,err:=json.Marshal(map[string]any{"user_id":uid,"ttl_minutes":ttl});must(err);return string(b)
    }
    request:=issueBody(recipient.ID,30)
    issue("",request,401);issue(viewer,request,403);issue(scoped,request,403);issue(owner,request,403)
    issue(cfg.AdminToken,issueBody(nativeAdmin.ID,30),403)
    issue(adminToken,issueBody(recipient.ID,1441),400)
    issue(adminToken,`{"user_id":"`+recipient.ID+`","ttl_minutes":30,"operation":"released_routine"}`,400)
    envSet(owner,`{"environment":"restricted"}`,200)
    issue(adminToken,request,409)
    envSet(owner,envBody,200)
    issue(adminToken,request,409)
    toggle:=func(token,body string,want int){
        t.Helper()
        r:=httptest.NewRequest(http.MethodPut,"/api/devices/"+agent.ID+"/l4-enabled",strings.NewReader(body))
        r.RemoteAddr="198.51.100.5:1234";r.Header.Set("Content-Type","application/json")
        if token!=""{r.Header.Set("Authorization","Bearer "+token)}
        rec:=httptest.NewRecorder();handler.ServeHTTP(rec,r)
        if rec.Code!=want{t.Fatalf("switch: %d want %d: %s",rec.Code,want,rec.Body.String())}
    }
    toggle(owner,`{"l4_enabled":true}`,403)
    toggle(scoped,`{"l4_enabled":true}`,403)
    toggle(adminToken,`{}`,400)
    toggle(adminToken,`{"l4_enabled":true}`,200)
    toggle(adminToken,`{"l4_enabled":false}`,200)
    issue(adminToken,request,409)
    toggle(adminToken,`{"l4_enabled":true}`,200)
    ownIssued:=issue(adminToken,issueBody(nativeAdmin.ID,30),201)
    var ownGrant struct{ ID string `json:"id"`; Operations map[string]bool `json:"operations"` }
    must(json.Unmarshal(ownIssued.Body.Bytes(),&ownGrant))
    if ownGrant.ID==""||len(ownGrant.Operations)!=1||!ownGrant.Operations["observe_identity"]{t.Fatal(ownIssued.Body.String())}
    res=call(adminToken,path+"?principal=mcp:"+nativeAdmin.ID,200)
    if !strings.Contains(res.Body.String(),ownGrant.ID){t.Fatal(res.Body.String())}
    revoke(adminToken,ownGrant.ID,`{"principal":"mcp:`+nativeAdmin.ID+`","environment":"lab"}`,200)
    // The same native administrator can still explicitly delegate to another user.
    issued:=issue(adminToken,request,201)
    var grant struct{ ID string `json:"id"`; Operations map[string]bool `json:"operations"` }
    must(json.Unmarshal(issued.Body.Bytes(),&grant))
    if grant.ID==""||len(grant.Operations)!=1||!grant.Operations["observe_identity"]{t.Fatal(issued.Body.String())}
    issue(adminToken,request,409)
    res=call(adminToken,path+"?principal=mcp:"+recipient.ID,200)
    if !strings.Contains(res.Body.String(),grant.ID){t.Fatal(res.Body.String())}
    revoke(adminToken,grant.ID,`{"principal":"mcp:`+recipient.ID+`","environment":"lab"}`,200)
    // Owner delegation to the same account is limited to an exact reviewed routine.
    sc,err:=st.CreateScript(ctx,&models.Script{Name:"owner-delegation-fixture",Shell:models.ShellPowerShell,Body:"Get-Date"});must(err)
    routineBody,err:=json.Marshal(map[string]any{"user_id":nativeAdmin.ID,"script_id":sc.ID,"ttl_minutes":30});must(err)
    routineIssue:=func(token string,want int)*httptest.ResponseRecorder{
        t.Helper()
        req:=httptest.NewRequest(http.MethodPost,path+"/routine",strings.NewReader(string(routineBody)))
        req.RemoteAddr="198.51.100.5:1234";req.Header.Set("Content-Type","application/json")
        if token!=""{req.Header.Set("Authorization","Bearer "+token)}
        rr:=httptest.NewRecorder();handler.ServeHTTP(rr,req)
        if rr.Code!=want{t.Fatalf("routine issue: %d want %d: %s",rr.Code,want,rr.Body.String())};return rr
    }
    routineIssue("",401);routineIssue(cfg.AdminToken,403);routineIssue(viewer,403)
    routineIssue(adminToken,409)
    must(st.SetScriptAIRelease(ctx,sc.ID,nativeAdmin.ID,models.ScriptContentHash(sc.Shell,sc.Body,nil),sc.UpdatedAt))
    rr:=routineIssue(adminToken,201)
    var rg struct{ ID string `json:"id"`; ScriptID string `json:"script_id"`; Operations map[string]bool `json:"operations"` }
    must(json.Unmarshal(rr.Body.Bytes(),&rg))
    if rg.ID==""||rg.ScriptID!=sc.ID||len(rg.Operations)!=1||!rg.Operations["released_routine"]{t.Fatal(rr.Body.String())}
    routineIssue(adminToken,409)
    revoke(adminToken,rg.ID,`{"principal":"mcp:`+nativeAdmin.ID+`","environment":"lab"}`,200)

	// Fixtures are inserted directly in this disposable schema; no grant
	// issuance API is used by this acceptance test.
	conn,err:=pgx.Connect(ctx,fixtureURL);must(err)
	defer conn.Close(context.Background())
	_,err=conn.Exec(ctx,`INSERT INTO farman_l4_grants(id,principal,device_id,environment,expires_at,operations)
	VALUES ('test-grant','p1',$1,'lab',now()+interval '1 hour','{"observe_identity":true}')`,agent.ID);must(err)
	revoke(viewer,"test-grant",valid,403)
	revoke(scoped,"test-grant",valid,403)
	revoke(owner,"test-grant",`{"principal":"p2","environment":"lab"}`,404)
	revoke(owner,"test-grant",`{"principal":"p1","environment":"development"}`,404)
	res=call(owner,path+"?principal=p1",200)
	if !strings.Contains(res.Body.String(),`"status":"active"`){t.Fatal(res.Body.String())}
	revoke(owner,"test-grant",valid,200)
	revoke(owner,"test-grant",valid,404)
	res=call(owner,path+"?principal=p1",200)
	if !strings.Contains(res.Body.String(),`"status":"revoked"`){t.Fatal(res.Body.String())}
	var count int
	must(conn.QueryRow(ctx,`SELECT count(*) FROM audit_log WHERE action='farman.l4.grant.revoke' AND target='test-grant'`).Scan(&count))
	if count!=1{t.Fatalf("audit count=%d",count)}
}

