//go:build !windows && !linux && !darwin

package main

func farmanExecutionIdentity() map[string]any {
    return map[string]any{"scope": "agent_process", "status": "unsupported"}
}
