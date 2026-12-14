package ai

import (
	"testing"

	"github.com/p1ngu/rmm/internal/models"
	"github.com/p1ngu/rmm/internal/protocol"
)

func TestFarmanWorkspaceScope(t *testing.T) {
	for _, tt := range []struct {
		kind, script, provider string
	}{
		{models.JobDeviceQuery, `{"query":"workspace_files","params":{"path":"reports"}}`, "metadata"},
		{protocol.JobTypeWorkspaceAction, `{"operation":"read_text","path":"reports/file"}`, "approved_actions"},
		{models.JobDeviceQuery, `{"query":"system"}`, ""},
		{"script", `{"query":"workspace_files"}`, ""},
	} {
		j := &models.Job{Type: tt.kind, Script: tt.script, Stdout: `{"workspace_provider":"spoofed"}`}
		out := jobForModel(j)
		got, present := out["workspace_provider"]
		if present != (tt.provider != "") || (present && got != tt.provider) {
			t.Fatalf("provider for %s: %v", tt.kind, got)
		}
		tc := ToolContext{Permissions: map[string]bool{models.PermDevicesView: true}}
		if tc.canAccessWorkspaceJob(j) != (tt.provider == "") {
			t.Fatal("incorrect access with files permission withdrawn")
		}
		tc.Permissions[models.PermDevicesFiles] = true
		if !tc.canAccessWorkspaceJob(j) {
			t.Fatal("both permissions present")
		}
	}
}
