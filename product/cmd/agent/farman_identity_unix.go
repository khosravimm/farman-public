//go:build linux || darwin

package main

import "os"

// UID zero describes this process in its current namespace, not host access.
func farmanExecutionIdentity() map[string]any {
    uid := os.Geteuid()
    return map[string]any{
        "scope": "agent_process", "status": "observed", "kind": "unix_effective_identity",
        "effective_uid": uid, "effective_gid": os.Getegid(), "is_root": uid == 0,
    }
}
