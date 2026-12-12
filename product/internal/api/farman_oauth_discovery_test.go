package api

import (
    "encoding/json"
    "io"
    "net/http"
    "net/http/httptest"
    "net/url"
    "strings"
    "testing"

    "github.com/p1ngu/rmm/internal/config"
)

const farmanTestIssuer = "https://mcp.farman.test"
const farmanTestResource = farmanTestIssuer + "/mcp"

func TestFarmanResourceValidation(t *testing.T) {
    s := &Server{cfg:&config.Config{MCPOAuthEnabled:true,MCPPublicURL:farmanTestIssuer}}
    for _, c := range []struct{ values []string; ok bool }{
        {nil,true},
        {[]string{farmanTestResource},true},
        {[]string{""},false},
        {[]string{"https://other.test/mcp"},false},
        {[]string{farmanTestResource,farmanTestResource},false},
        {[]string{farmanTestResource+"/"},false},
    } {
        if s.farmanResourceValid(c.values)!=c.ok { t.Fatalf("resource validation failed for %v",c.values) }
    }
    params:=parseAuthzParams(url.Values{"resource":{farmanTestResource}})
    if authzQuery(params).Get("resource")!=farmanTestResource { t.Fatal("resource lost during consent flow") }
    for _, enabled:=range []bool{false,true} {
        s.cfg.MCPOAuthEnabled=enabled
        for _, path:=range []string{"/mcp","/api/devices"} {
            for _, invalid:=range []bool{false,true} {
                w:=httptest.NewRecorder()
                s.farmanMCPChallenge(w,httptest.NewRequest("POST",path,nil),invalid)
                got:=w.Header().Get("WWW-Authenticate")
                if enabled && path=="/mcp" {
                    if !strings.Contains(got,farmanTestIssuer+"/.well-known/oauth-protected-resource/mcp") || strings.Contains(got,"invalid_token")!=invalid { t.Fatalf("bad challenge %q",got) }
                } else if got!="" { t.Fatalf("unexpected challenge: %q",got) }
            }
        }
    }
}

func TestFarmanOAuthDiscoveryIntegration(t *testing.T) {
    f:=newAppsFixture(t)
    f.srv.cfg.MCPPublicURL=farmanTestIssuer
    for _, path:=range []string{"/.well-known/oauth-protected-resource","/.well-known/oauth-protected-resource/mcp","/.well-known/oauth-authorization-server"} {
        r,err:=f.browser.Get(f.url+path)
        if err!=nil {t.Fatal(err)}
        var obj map[string]any
        err=json.NewDecoder(r.Body).Decode(&obj)
        r.Body.Close()
        if err!=nil || r.StatusCode!=200 {t.Fatalf("metadata %s %d %v",path,r.StatusCode,err)}
        if strings.HasSuffix(path,"oauth-authorization-server") {
            if obj["issuer"]!=farmanTestIssuer || obj["authorization_response_iss_parameter_supported"]!=true {t.Fatalf("invalid AS metadata: %v",obj)}
        } else {
            issuers,ok:=obj["authorization_servers"].([]any)
            if obj["resource"]!=farmanTestResource || !ok || len(issuers)!=1 || issuers[0]!=farmanTestIssuer {t.Fatalf("invalid resource metadata: %v",obj)}
        }
    }
    for _, bearer:=range []string{"","Bearer nonexistent"} {
        req,err:=http.NewRequest("POST",f.url+"/mcp",strings.NewReader("{}"))
        if err!=nil {t.Fatal(err)}
        if bearer!="" {req.Header.Set("Authorization",bearer)}
        req.Header.Set("Content-Type","application/json")
        req.Header.Set("Accept","application/json, text/event-stream")
        r,err:=f.browser.Do(req)
        if err!=nil {t.Fatal(err)}
        r.Body.Close()
        got:=r.Header.Get("WWW-Authenticate")
        if r.StatusCode!=401 || !strings.Contains(got,farmanTestIssuer+"/.well-known/oauth-protected-resource/mcp") || strings.Contains(got,"invalid_token")!=(bearer!="") {t.Fatalf("auth discovery %d %q",r.StatusCode,got)}
    }
}

func TestFarmanOAuthResourceIssuerIntegration(t *testing.T) {
    f:=newAppsFixture(t)
    f.srv.cfg.MCPPublicURL=farmanTestIssuer
    cb:="https://claude.ai/cb"
    status,id:=f.register(cb)
    if status!=201 {t.Fatalf("register %d",status)}
    q:=f.authzQuery(id,cb)
    q.Set("resource","https://other.test/mcp")
    res,err:=f.browser.Get(f.url+"/oauth/authorize?"+q.Encode())
    if err!=nil {t.Fatal(err)}
    res.Body.Close()
    loc,err:=url.Parse(res.Header.Get("Location"))
    if err!=nil || res.StatusCode!=302 || loc.Query().Get("error")!="invalid_target" || loc.Query().Get("iss")!=farmanTestIssuer || loc.Query().Get("state")!="s" {t.Fatalf("invalid resource redirect %d %v",res.StatusCode,loc)}
    q.Set("resource",farmanTestResource)
    res,err=f.browser.Get(f.url+"/oauth/authorize?"+q.Encode())
    if err!=nil {t.Fatal(err)}
    body,err:=io.ReadAll(res.Body);res.Body.Close()
    if err!=nil || res.StatusCode!=200 || !strings.Contains(string(body),`name="resource" value="`+farmanTestResource+`"`) {t.Fatalf("resource missing in consent form: %d",res.StatusCode)}
    q.Set("username",f.username);q.Set("password",f.password);q.Set("action","allow")
    res,err=f.browser.PostForm(f.url+"/oauth/authorize",q)
    if err!=nil {t.Fatal(err)}
    res.Body.Close()
    loc,err=url.Parse(res.Header.Get("Location"))
    if err!=nil || res.StatusCode!=302 || loc.Query().Get("code")=="" || loc.Query().Get("iss")!=farmanTestIssuer {t.Fatalf("missing issuer on success: %d",res.StatusCode)}
    form:=url.Values{"grant_type":{"authorization_code"},"code":{loc.Query().Get("code")},"code_verifier":{f.verifier},"client_id":{id},"redirect_uri":{cb},"resource":{"https://other.test/mcp"}}
    if tok:=f.token(form);tok["error"]!="invalid_target" {t.Fatal("wrong token resource not rejected")}
    form.Set("resource",farmanTestResource)
    tok:=f.token(form)
    access,ok:=tok["access_token"].(string)
    if !ok || access=="" {t.Fatal("valid code exchange failed")}
    if status:=f.mcpStatus(access);status!=200 {t.Fatalf("valid token MCP status %d",status)}
}
