//go:build windows

package main

import "golang.org/x/sys/windows"

// Report process identity, not the caller's permissions or a future job token.
// Do not disclose personal account names or SIDs.
func farmanExecutionIdentity() map[string]any {
    result := map[string]any{"scope": "agent_process", "status": "unavailable"}
    user, err := windows.GetCurrentProcessToken().GetTokenUser()
    if err != nil || user == nil || user.User.Sid == nil {
        return result
    }
    result["status"] = "observed"
    result["kind"] = "windows_process_token"
    result["is_system"] = user.User.Sid.String() == "S-1-5-18"
    return result
}
