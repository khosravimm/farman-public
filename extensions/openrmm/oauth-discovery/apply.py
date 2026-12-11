"""Apply bounded OAuth discovery/issuer/resource-validation candidate to exact pinned upstream blobs."""
import subprocess,sys
from pathlib import Path
root=Path(sys.argv[1]).resolve()
changes={
  "internal/api/api.go": [
    [
      "r.Get(\"/.well-known/oauth-protected-resource\", s.oauthProtectedResourceMeta)",
      "r.Get(\"/.well-known/oauth-protected-resource\", s.oauthProtectedResourceMeta)\n\t\tr.Get(\"/.well-known/oauth-protected-resource/mcp\", s.oauthProtectedResourceMeta)",
      1
    ],
    [
      "if token == \"\" {\n\t\t\twriteErr(w, http.StatusUnauthorized, \"missing bearer token\")",
      "if token == \"\" {\n\t\t\ts.farmanMCPChallenge(w, r, false)\n\t\t\twriteErr(w, http.StatusUnauthorized, \"missing bearer token\")",
      1
    ],
    [
      "if errors.Is(err, store.ErrNotFound) {\n\t\t\t\twriteErr(w, http.StatusUnauthorized, \"invalid token\")",
      "if errors.Is(err, store.ErrNotFound) {\n\t\t\t\ts.farmanMCPChallenge(w, r, true)\n\t\t\t\twriteErr(w, http.StatusUnauthorized, \"invalid token\")",
      1
    ]
  ],
  "internal/api/api_oauth.go": [
    [
      "\t\"net/url\"\n",
      "\t\"net/url\"\n\t\"strconv\"\n",
      1
    ],
    [
      "\t\t\"issuer\":                                base,",
      "\t\t\"issuer\":                                base,\n\t\t\"authorization_response_iss_parameter_supported\": true,",
      1
    ],
    [
      "\t\t\"authorization_servers\": []string{base},",
      "\t\t\"authorization_servers\": []string{base},\n\t\t\"scopes_supported\": []string{oauthScope},\n\t\t\"bearer_methods_supported\": []string{\"header\"},",
      1
    ],
    [
      "// ---------- Dynamic Client Registration (RFC 7591) ----------",
      "// farmanMCPChallenge advertises only the configured canonical resource.\nfunc (s *Server) farmanMCPChallenge(w http.ResponseWriter, r *http.Request, invalid bool) {\n    if !s.cfg.MCPOAuthEnabled || !(r.URL.Path == \"/mcp\" || strings.HasPrefix(r.URL.Path, \"/mcp/\")) { return }\n    base := s.issuerBase()\n    u, err := url.Parse(base)\n    if err != nil || u.Scheme != \"https\" || u.Host == \"\" || u.User != nil || u.RawQuery != \"\" || u.Fragment != \"\" || u.Path != \"\" { return }\n    value := \"Bearer resource_metadata=\" + strconv.Quote(base + \"/.well-known/oauth-protected-resource/mcp\") + \", scope=\" + strconv.Quote(oauthScope)\n    if invalid { value += \", error=\\\"invalid_token\\\"\" }\n    w.Header().Set(\"WWW-Authenticate\", value)\n}\n\n// The deployed AS has exactly one MCP resource. Missing resource remains\n// supported for existing clients; an explicit value must match exactly.\n// Persistent audience binding and refresh-client binding are separate gates.\nfunc (s *Server) farmanResourceValid(resources []string) bool {\n    return len(resources) == 0 || (len(resources) == 1 && resources[0] == s.issuerBase()+\"/mcp\" && s.issuerBase() != \"\")\n}\n\n// ---------- Dynamic Client Registration (RFC 7591) ----------",
      1
    ],
    [
      "\tCodeChallenge, CodeChallengeMethod                string",
      "\tCodeChallenge, CodeChallengeMethod                string\n\tResources []string",
      1
    ],
    [
      "\t\tCodeChallengeMethod: q.Get(\"code_challenge_method\"),",
      "\t\tCodeChallengeMethod: q.Get(\"code_challenge_method\"),\n\t\tResources: q[\"resource\"],",
      1
    ],
    [
      "\tif p.ResponseType != \"code\" {",
      "\tif !s.farmanResourceValid(p.Resources) { return true, \"invalid_target\" }\n\tif p.ResponseType != \"code\" {",
      1
    ],
    [
      "\t\tCodeChallengeMethod: r.PostForm.Get(\"code_challenge_method\"),",
      "\t\tCodeChallengeMethod: r.PostForm.Get(\"code_challenge_method\"),\n\t\tResources: r.PostForm[\"resource\"],",
      1
    ],
    [
      "redirectAuthzError(w, r, p.RedirectURI, p.State, \"access_denied\")",
      "redirectAuthzError(w, r, p.RedirectURI, p.State, \"access_denied\", s.issuerBase())",
      1
    ],
    [
      "redirectAuthzError(w, r, p.RedirectURI, p.State, errCode)",
      "redirectAuthzError(w, r, p.RedirectURI, p.State, errCode, s.issuerBase())",
      2
    ],
    [
      "\tq.Set(\"code\", code)",
      "\tq.Set(\"code\", code)\n\tq.Set(\"iss\", s.issuerBase())",
      1
    ],
    [
      "func redirectAuthzError(w http.ResponseWriter, r *http.Request, redirectURI, state, errCode string) {",
      "func redirectAuthzError(w http.ResponseWriter, r *http.Request, redirectURI, state, errCode string, issuer ...string) {",
      1
    ],
    [
      "\tq.Set(\"error\", errCode)",
      "\tq.Set(\"error\", errCode)\n\tif len(issuer) == 1 { q.Set(\"iss\", issuer[0]) }",
      1
    ],
    [
      "\tswitch r.PostForm.Get(\"grant_type\") {",
      "\tif !s.farmanResourceValid(r.PostForm[\"resource\"]) { oauthTokenErr(w, \"invalid_target\"); return }\n\tswitch r.PostForm.Get(\"grant_type\") {",
      1
    ],
    [
      " <input type=\"hidden\" name=\"code_challenge_method\" value=\"{{.P.CodeChallengeMethod}}\">",
      " <input type=\"hidden\" name=\"code_challenge_method\" value=\"{{.P.CodeChallengeMethod}}\">\n {{range .P.Resources}}<input type=\"hidden\" name=\"resource\" value=\"{{.}}\">{{end}}",
      1
    ],
    [
      "\treturn q\n}",
      "\tif len(p.Resources) > 0 { q[\"resource\"] = append([]string(nil),p.Resources...) }\n\treturn q\n}",
      1
    ]
  ],
  "internal/api/api_oauth_sso.go": [
    [
      "redirectAuthzError(w, r, p.RedirectURI, p.State, errCode)",
      "redirectAuthzError(w, r, p.RedirectURI, p.State, errCode, s.issuerBase())",
      1
    ]
  ]
}
expected={
  "internal/api/api.go": "e0127f874ec825a55f20a69ebdfa241fcbc76b97",
  "internal/api/api_oauth.go": "b4509d36905ab88142b8ee2d0db7f37879086e09",
  "internal/api/api_oauth_sso.go": "499b8bc054ee899fdf9f75d20e2ccb7fdb4ed4a6"
}
for name,replacements in changes.items():
    path=root/name
    actual=subprocess.check_output(['git','-C',str(root),'hash-object',name],text=True).strip()
    assert actual==expected[name],(name,actual)
    s=path.read_text(encoding='utf-8')
    for before,after,count in replacements:
        assert s.count(before)==count,(name,before)
        s=s.replace(before,after)
    path.write_text(s,encoding='utf-8')
print('OAUTH_DISCOVERY_CANDIDATE_APPLIED')
# The resource list makes authzParams non-comparable. Preserve exact test semantics
# by using deep equality, including the resource slice.
for name, sha, before, after in [
    ("internal/api/api_oauth_sso_e2e_test.go", "7ebd40c7ef5473eea7f06d443be25892ccef0bb1", "p != sampleAuthz()", "!reflect.DeepEqual(p, sampleAuthz())"),
    ("internal/api/api_oauth_sso_test.go", "6a549ad1d60c49b5cca6355c06a460fae1394cd3", "got != sampleAuthz()", "!reflect.DeepEqual(got, sampleAuthz())"),
]:
    assert subprocess.check_output(['git','-C',str(root),'hash-object',name],text=True).strip()==sha
    p=root/name
    s=p.read_text(encoding='utf-8')
    assert s.count(before)==1 and s.count('\t"net/url"\n')==1
    s=s.replace(before,after).replace('\t"net/url"\n','\t"net/url"\n\t"reflect"\n')
    p.write_text(s,encoding='utf-8')

# Persistent resource binding and refresh-client validation.
name='internal/store/store_oauth.go'
assert subprocess.check_output(['git','-C',str(root),'hash-object',name],text=True).strip()=="b7183322aa131d5324ea0c8fe24b8bfbc4abf751"
p=root/name
s=p.read_text(encoding='utf-8')
for before,after,count in [
  [
    "expiresAt time.Time) error {",
    "expiresAt time.Time, resources ...string) error {",
    1
  ],
  [
    "INSERT INTO oauth_codes (code_hash, client_id, user_id, redirect_uri, code_challenge, scope, expires_at)\n\t\t VALUES ($1,$2,$3,$4,$5,$6,$7)",
    "INSERT INTO oauth_codes (code_hash, client_id, user_id, redirect_uri, code_challenge, scope, expires_at, resource)\n\t\t VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
    1
  ],
  [
    "codeHash, clientID, userID, redirectURI, codeChallenge, scope, expiresAt)",
    "codeHash, clientID, userID, redirectURI, codeChallenge, scope, expiresAt, oauthResource(resources))",
    1
  ],
  [
    "func (s *Store) ConsumeOAuthCode(ctx context.Context, codeHash string)",
    "func (s *Store) ConsumeOAuthCode(ctx context.Context, codeHash string, resources ...string)",
    1
  ],
  [
    "DELETE FROM oauth_codes o WHERE code_hash=$1 AND expires_at > now()",
    "DELETE FROM oauth_codes o WHERE code_hash=$1 AND expires_at > now() AND o.resource=$2",
    1
  ],
  [
    "scope`, codeHash).",
    "scope`, codeHash, oauthResource(resources)).",
    1
  ],
  [
    "expiresAt, refreshExpiresAt time.Time) error {",
    "expiresAt, refreshExpiresAt time.Time, resources ...string) error {",
    1
  ],
  [
    "INSERT INTO oauth_tokens (token_hash, refresh_hash, client_id, user_id, scope, expires_at, refresh_expires_at)\n\t\t SELECT $1,$2,$3,$4,$5,$6,$7 FROM users u WHERE u.id=$4 AND u.disabled_at IS NULL",
    "INSERT INTO oauth_tokens (token_hash, refresh_hash, client_id, user_id, scope, expires_at, refresh_expires_at, resource)\n\t\t SELECT $1,$2,$3,$4,$5,$6,$7,$8 FROM users u WHERE u.id=$4 AND u.disabled_at IS NULL",
    1
  ],
  [
    "tokenHash, refreshHash, clientID, userID, scope, expiresAt, refreshExpiresAt)",
    "tokenHash, refreshHash, clientID, userID, scope, expiresAt, refreshExpiresAt, oauthResource(resources))",
    1
  ],
  [
    "func (s *Store) OAuthTokenPrincipal(ctx context.Context, tokenHash string)",
    "func (s *Store) OAuthTokenPrincipal(ctx context.Context, tokenHash string, resources ...string)",
    1
  ],
  [
    "WHERE o.token_hash=$1 AND o.expires_at > now() AND u.disabled_at IS NULL`, tokenHash).",
    "WHERE o.token_hash=$1 AND o.expires_at > now() AND u.disabled_at IS NULL AND o.resource=$2 AND o.scope='mcp'`, tokenHash, oauthResource(resources)).",
    1
  ],
  [
    "func (s *Store) ConsumeOAuthRefresh(ctx context.Context, refreshHash string) (clientID, userID, scope string, ok bool, err error) {",
    "func oauthResource(resources []string) string {\n    if len(resources)==1 { return resources[0] }\n    return \"\"\n}\n\n// Legacy internal callers only match unbound rows; live API uses the bound method.\nfunc (s *Store) ConsumeOAuthRefresh(ctx context.Context, refreshHash string) (clientID, userID, scope string, ok bool, err error) {\n    return s.consumeOAuthRefresh(ctx,refreshHash,\"\",\"\")\n}\nfunc (s *Store) ConsumeOAuthRefreshBound(ctx context.Context, refreshHash, expectedClient, resource string) (clientID, userID, scope string, ok bool, err error) {\n    if expectedClient==\"\" || resource==\"\" {return \"\",\"\",\"\",false,nil}\n    return s.consumeOAuthRefresh(ctx,refreshHash,expectedClient,resource)\n}\nfunc (s *Store) consumeOAuthRefresh(ctx context.Context, refreshHash, expectedClient, resource string) (clientID, userID, scope string, ok bool, err error) {",
    1
  ],
  [
    "DELETE FROM oauth_tokens t WHERE t.refresh_hash=$1\n\t\t AND (t.refresh_expires_at IS NULL OR t.refresh_expires_at > now())",
    "DELETE FROM oauth_tokens t WHERE t.refresh_hash=$1\n\t\t AND t.resource=$2 AND ($3='' OR t.client_id=$3) AND t.scope='mcp'\n\t\t AND t.refresh_expires_at > now()",
    1
  ],
  [
    "scope`, refreshHash).",
    "scope`, refreshHash, resource, expectedClient).",
    1
  ]
]:
    assert s.count(before)==count,(name,before)
    s=s.replace(before,after)
p.write_text(s,encoding='utf-8')
for name,before,after in [
  [
    "internal/api/api.go",
    "s.store.OAuthTokenPrincipal(ctx, hash)",
    "s.store.OAuthTokenPrincipal(ctx, hash, s.issuerBase()+\"/mcp\")"
  ],
  [
    "internal/api/api_oauth.go",
    "p.RedirectURI, p.CodeChallenge, oauthScope, time.Now().Add(oauthCodeTTL));",
    "p.RedirectURI, p.CodeChallenge, oauthScope, time.Now().Add(oauthCodeTTL), s.issuerBase()+\"/mcp\");"
  ],
  [
    "internal/api/api_oauth.go",
    "s.store.ConsumeOAuthCode(r.Context(), auth.Hash(code))",
    "s.store.ConsumeOAuthCode(r.Context(), auth.Hash(code), s.issuerBase()+\"/mcp\")"
  ],
  [
    "internal/api/api_oauth.go",
    "s.store.ConsumeOAuthRefresh(r.Context(), auth.Hash(refresh))",
    "s.store.ConsumeOAuthRefreshBound(r.Context(), auth.Hash(refresh), r.PostForm.Get(\"client_id\"), s.issuerBase()+\"/mcp\")"
  ],
  [
    "internal/api/api_oauth.go",
    "now.Add(oauthTokenTTL), now.Add(oauthRefreshTTL));",
    "now.Add(oauthTokenTTL), now.Add(oauthRefreshTTL), s.issuerBase()+\"/mcp\");"
  ]
]:
    p=root/name
    s=p.read_text(encoding='utf-8')
    assert s.count(before)==1,(name,before)
    p.write_text(s.replace(before,after),encoding='utf-8')
for name,content in [
  [
    "internal/store/migrations/048_farman_oauth_resource.sql",
    "-- Bind OAuth credentials to the canonical MCP resource; legacy rows remain unbound.\nALTER TABLE oauth_codes ADD COLUMN IF NOT EXISTS resource TEXT NOT NULL DEFAULT '';\nALTER TABLE oauth_tokens ADD COLUMN IF NOT EXISTS resource TEXT NOT NULL DEFAULT '';\n"
  ],
  [
    "internal/store/farman_oauth_binding_test.go",
    "package store\n\nimport (\n    \"context\"\n    \"os\"\n    \"testing\"\n    \"time\"\n    \"github.com/p1ngu/rmm/internal/models\"\n)\nfunc TestFarmanOAuthResourceClientBindingIntegration(t *testing.T) {\n    db:=os.Getenv(\"RMM_TEST_DATABASE_URL\")\n    if db==\"\" {t.Skip(\"RMM_TEST_DATABASE_URL is not set\")}\n    ctx,cancel:=context.WithTimeout(context.Background(),30*time.Second);defer cancel()\n    st:=newIsolatedStore(t,\"farman_oauth_binding\",db)\n    if err:=st.CreateOAuthClient(ctx,\"client-a\",\"A\",[]string{\"https://client.test/cb\"});err!=nil {t.Fatal(err)}\n    if err:=st.CreateOAuthClient(ctx,\"client-b\",\"B\",[]string{\"https://client.test/cb\"});err!=nil {t.Fatal(err)}\n    u,err:=st.CreateUser(ctx,\"farman-binding\",\"synthetic-password-hash\",models.RoleTech);if err!=nil {t.Fatal(err)}\n    resource:=\"https://mcp.farman.test/mcp\"\n    other:=\"https://other.test/mcp\"\n    now:=time.Now()\n    if err:=st.CreateOAuthCode(ctx,\"code\",\"client-a\",u.ID,\"https://client.test/cb\",\"challenge\",\"mcp\",now.Add(time.Minute),resource);err!=nil {t.Fatal(err)}\n    if _,_,_,_,_,ok,err:=st.ConsumeOAuthCode(ctx,\"code\",other);ok||err!=nil {t.Fatal(\"wrong resource consumed code\")}\n    if _,_,_,_,_,ok,err:=st.ConsumeOAuthCode(ctx,\"code\",resource);!ok||err!=nil {t.Fatalf(\"right resource code: %v %v\",ok,err)}\n    if _,_,_,_,_,ok,err:=st.ConsumeOAuthCode(ctx,\"code\",resource);ok||err!=nil {t.Fatal(\"replayed code accepted\")}\n    refresh:=\"refresh\"\n    if err:=st.CreateOAuthToken(ctx,\"access\",&refresh,\"client-a\",u.ID,\"mcp\",now.Add(time.Hour),now.Add(24*time.Hour),resource);err!=nil {t.Fatal(err)}\n    for _,aud:=range []string{\"\",other} {\n        if _,_,ok,err:=st.OAuthTokenPrincipal(ctx,\"access\",aud);ok||err!=nil {t.Fatal(\"wrong audience access accepted\")}\n    }\n    if _,_,ok,err:=st.OAuthTokenPrincipal(ctx,\"access\",resource);!ok||err!=nil {t.Fatal(\"correct audience denied\")}\n    for _,bad:=range [][2]string{{\"client-b\",resource},{\"client-a\",other},{\"\",resource}} {\n        if _,_,_,ok,err:=st.ConsumeOAuthRefreshBound(ctx,refresh,bad[0],bad[1]);ok||err!=nil {t.Fatal(\"wrong binding refresh accepted\")}\n    }\n    if c,_,_,ok,err:=st.ConsumeOAuthRefreshBound(ctx,refresh,\"client-a\",resource);!ok||err!=nil||c!=\"client-a\" {t.Fatalf(\"correct refresh denied: %v %v\",ok,err)}\n    if _,_,_,ok,err:=st.ConsumeOAuthRefreshBound(ctx,refresh,\"client-a\",resource);ok||err!=nil {t.Fatal(\"replayed refresh accepted\")}\n    if _,_,ok,err:=st.OAuthTokenPrincipal(ctx,\"access\",resource);ok||err!=nil {t.Fatal(\"old access survived rotation\")}\n}\n"
  ]
]:
    p=root/name
    assert not p.exists()
    p.write_text(content,encoding='utf-8')
print('OAUTH_RESOURCE_BINDING_CANDIDATE_APPLIED')

# Register the migration explicitly; upstream does not auto-discover SQL files.
name='internal/store/migrations.go'
assert subprocess.check_output(['git','-C',str(root),'hash-object',name],text=True).strip()=='7b8efdacaf17cf071d090f8bc5dbc997a988a8ac'
p=root/name
s=p.read_text(encoding='utf-8')
before='var migrationV47SQL string'
after=before+'\n\n//go:embed migrations/048_farman_oauth_resource.sql\nvar migrationV48SQL string'
assert s.count(before)==1
s=s.replace(before,after)
before='\t{version: 47, name: "job_task_timeout", sql: migrationV47SQL},'
after=before+'\n\t{version: 48, name: "farman_oauth_resource", sql: migrationV48SQL},'
assert s.count(before)==1
p.write_text(s.replace(before,after),encoding='utf-8')
print('OAUTH_MIGRATION_REGISTERED')

# Maintain the canonical schema snapshot as well as the registered migration.
name='db/schema.sql'
assert subprocess.check_output(['git','-C',str(root),'hash-object',name],text=True).strip()=='b5c571c30ba6887271d157d3d80699d142d0aafe'
p=root/name
s=p.read_text(encoding='utf-8')
before='ALTER TABLE oauth_tokens ADD COLUMN IF NOT EXISTS refresh_expires_at TIMESTAMPTZ;'
assert s.count(before)==1
p.write_text(s.replace(before,before+"\nALTER TABLE oauth_codes ADD COLUMN IF NOT EXISTS resource TEXT NOT NULL DEFAULT '';\nALTER TABLE oauth_tokens ADD COLUMN IF NOT EXISTS resource TEXT NOT NULL DEFAULT '';"),encoding='utf-8')
