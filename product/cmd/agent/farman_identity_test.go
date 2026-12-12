package main

import (
    "context"
    "encoding/json"
    "runtime"
    "testing"
)

func TestFarmanExecutionIdentity(t *testing.T) {
    got := farmanExecutionIdentity()
    if got["scope"] != "agent_process" {
        t.Fatalf("wrong identity scope: %v", got)
    }
    switch runtime.GOOS {
    case "windows":
        if got["status"] != "observed" || got["kind"] != "windows_process_token" {
            t.Fatalf("identity unavailable: %v", got)
        }
        if _, ok := got["is_system"].(bool); !ok {
            t.Fatal("missing SYSTEM classification")
        }
    case "linux", "darwin":
        uid, ok := got["effective_uid"].(int)
        if !ok || uid < 0 || got["status"] != "observed" ||
            got["kind"] != "unix_effective_identity" || got["is_root"] != (uid == 0) {
            t.Fatalf("inconsistent Unix identity: %v", got)
        }
        if gid, ok := got["effective_gid"].(int); !ok || gid < 0 {
            t.Fatal("missing effective GID")
        }
    default:
        if got["status"] != "unsupported" {
            t.Fatalf("unexpected support: %v", got)
        }
    }
    t.Logf("identity: %v", got)
}

func TestFarmanIdentityInSystemQuery(t *testing.T) {
    code, output, stderr := deviceQuery(context.Background(), `{"query":"system"}`)
    if code != 0 {
        t.Fatalf("system query failed: %d %s", code, stderr)
    }
    var report struct {
        Result struct {
            Identity map[string]any `json:"execution_identity"`
        } `json:"result"`
    }
    if err := json.Unmarshal([]byte(output), &report); err != nil {
        t.Fatal(err)
    }
    if report.Result.Identity["scope"] != "agent_process" ||
        report.Result.Identity["status"] != farmanExecutionIdentity()["status"] {
        t.Fatalf("missing identity report: %v", report.Result.Identity)
    }
    code, _, _ = deviceQuery(context.Background(), `{"query":"system","params":{"command":"whoami"}}`)
    if code == 0 {
        t.Fatal("system query must reject extra parameters")
    }
}
