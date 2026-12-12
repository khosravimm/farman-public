package mcpserver

import (
    "bytes"
    "context"
    "encoding/json"
    "net/http"
    "net/http/httptest"
    "strings"
    "testing"

    "github.com/p1ngu/rmm/internal/config"
    "github.com/p1ngu/rmm/internal/models"
)

func TestFarmanModernTransport(t *testing.T) {
    identify := func(r *http.Request) Identity {
        p := r.Header.Get("Authorization")
        permissions := map[string]bool{}
        if p == "Bearer observer" {
            permissions[models.PermJobsCreate] = true
        }
        return Identity{Principal:p, Permissions:permissions}
    }
    h := Handler(nil,nil,nil,&config.Config{},identify,func(token string) AuthorizeFunc {
        return func(context.Context)(Identity,error) {
            return identify(&http.Request{Header:http.Header{"Authorization":[]string{token}}}),nil
        }
    })
    rpc := func(method,header,version,token string,params map[string]any) *httptest.ResponseRecorder {
        body,err:=json.Marshal(map[string]any{"jsonrpc":"2.0","id":1,"method":method,"params":params})
        if err!=nil {t.Fatal(err)}
        req:=httptest.NewRequest(http.MethodPost,"/mcp",bytes.NewReader(body))
        req.Header.Set("Authorization","Bearer "+token)
        req.Header.Set("Content-Type","application/json")
        req.Header.Set("Accept","application/json, text/event-stream")
        req.Header.Set("MCP-Protocol-Version",version)
        if header!="" {req.Header.Set("Mcp-Method",header)}
        w:=httptest.NewRecorder()
        h.ServeHTTP(w,req)
        return w
    }
    meta:=map[string]any{"_meta":map[string]any{
        "io.modelcontextprotocol/protocolVersion":"2026-07-28",
        "io.modelcontextprotocol/clientInfo":map[string]string{"name":"farman-test","version":"1"},
        "io.modelcontextprotocol/clientCapabilities":map[string]any{},
    }}
    w:=rpc("server/discover","server/discover","2026-07-28","observer",meta)
    if w.Code!=200 || !strings.Contains(w.Body.String(),"2026-07-28") || !strings.Contains(w.Body.String(),"Farman") || w.Header().Get("Mcp-Session-Id")!="" {
        t.Fatalf("modern discover: %d %s",w.Code,w.Body.String())
    }
    w=rpc("tools/list","tools/list","2026-07-28","observer",meta)
    if w.Code!=200 || !strings.Contains(w.Body.String(),"propose_script") || !strings.Contains(w.Body.String(),"\"cacheScope\":\"private\"") || w.Header().Get("Mcp-Session-Id")!="" {
        t.Fatalf("modern list: %d %s",w.Code,w.Body.String())
    }
    w=rpc("tools/list","tools/list","2026-07-28","restricted",meta)
    if w.Code!=200 || strings.Contains(w.Body.String(),"propose_script") {
        t.Fatalf("scope leak: %d %s",w.Code,w.Body.String())
    }
    w=rpc("tools/list","server/discover","2026-07-28","observer",meta)
    if w.Code!=400 || !strings.Contains(w.Body.String(),"-32020") {
        t.Fatalf("header mismatch: %d %s",w.Code,w.Body.String())
    }
    w=rpc("tools/list","","2026-07-28","observer",meta)
    if w.Code!=400 || !strings.Contains(w.Body.String(),"-32020") {
        t.Fatalf("missing method header: %d %s",w.Code,w.Body.String())
    }
}
