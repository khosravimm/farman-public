package ai

import (
	"testing"

	"github.com/p1ngu/rmm/internal/models"
)

func toolNameSet(tools []Tool) map[string]bool {
	out := make(map[string]bool, len(tools))
	for _, tool := range tools {
		out[tool.Function.Name] = true
	}
	return out
}

func requireToolNames(t *testing.T, tools []Tool, want ...string) {
	t.Helper()
	got := toolNameSet(tools)
	for _, name := range want {
		if !got[name] {
			t.Errorf("expected tool %q in selected catalog; got %v", name, got)
		}
	}
}

func forbidToolNames(t *testing.T, tools []Tool, forbidden ...string) {
	t.Helper()
	got := toolNameSet(tools)
	for _, name := range forbidden {
		if got[name] {
			t.Errorf("unexpected tool %q in selected catalog", name)
		}
	}
}

func TestToolsForMessagePersianGreetingSkipsOperationalCatalog(t *testing.T) {
	history := []Message{{Role: "user", Content: "سرور LAB-AI را بررسی کن"}}
	tools, prompt := toolsForMessage(nil, history, "سلام، خوبی؟")
	if len(tools) != 0 {
		t.Fatalf("greeting exposed %d tools", len(tools))
	}
	if prompt != conversationPrompt {
		t.Fatal("greeting did not use the compact conversational prompt")
	}
}

func TestToolsForMessageEnglishGreetingSkipsOperationalCatalog(t *testing.T) {
	tools, prompt := toolsForMessage(nil, nil, "Hello!")
	if len(tools) != 0 || prompt != conversationPrompt {
		t.Fatalf("greeting route = %d tools, prompt %q", len(tools), prompt)
	}
}

func TestToolsForMessageDeviceStatusSelectsDeviceTools(t *testing.T) {
	tools, prompt := toolsForMessage(nil, nil, "وضعیت سرور LAB-AI را بررسی کن")
	if prompt != systemPrompt {
		t.Fatal("device query did not use the operational system prompt")
	}
	requireToolNames(t, tools, "list_devices", "query_device", "get_inventory", "fleet_summary")
	forbidToolNames(t, tools, "install_software", "propose_policy", "query_audit")
}

func TestToolsForMessageSoftwareActionIncludesApprovalTools(t *testing.T) {
	tools, _ := toolsForMessage(nil, nil, "نرم افزار Chrome را روی Old-AI نصب کن")
	requireToolNames(t, tools, "list_devices", "get_inventory", "install_software", "propose_script", "propose_bulk_deploy")
	forbidToolNames(t, tools, "propose_policy", "query_audit", "list_checks")
}

func TestToolsForMessageAuditSelectsAuditTools(t *testing.T) {
	tools, _ := toolsForMessage(nil, nil, "سوابق ممیزی را بررسی کن")
	requireToolNames(t, tools, "query_audit", "export_audit")
	forbidToolNames(t, tools, "install_software", "propose_policy", "list_checks")
}

func TestToolsForMessagePatchRequestSelectsPatchTools(t *testing.T) {
	tools, _ := toolsForMessage(nil, nil, "فهرست patchهای امنیتی را نشان بده")
	requireToolNames(t, tools, "list_patches", "install_patches", "list_patch_policies", "propose_patch_policy")
	forbidToolNames(t, tools, "install_software", "query_audit")
}

func TestToolsForMessageWorkspaceL4RequestSelectsWorkspaceTools(t *testing.T) {
	tools, _ := toolsForMessage(nil, nil, "L4 فایل‌های دستگاه را فهرست کن")
	requireToolNames(t, tools, "list_workspace_files", "propose_workspace_action", "list_l4_grant_status", "query_device")
	forbidToolNames(t, tools, "install_software", "query_audit")
}

func TestToolsForMessageShortConfirmationRetainsPreviousIntent(t *testing.T) {
	history := []Message{
		{Role: "user", Content: "سرویس nginx را روی LAB-AI ریستارت کن"},
		{Role: "assistant", Content: "این عملیات به‌صورت پیشنهاد ثبت می‌شود."},
		{Role: "user", Content: "بله"},
	}
	tools, prompt := toolsForMessage(nil, history, "بله")
	if prompt != systemPrompt {
		t.Fatal("short confirmation lost the preceding operational intent")
	}
	requireToolNames(t, tools, "restart_service", "list_devices", "propose_script")
}

func TestToolsForMessageUnknownOperationalRequestFallsBackToAuthorizedCatalog(t *testing.T) {
	tools, prompt := toolsForMessage(nil, nil, "لطفاً بررسی کن")
	if prompt != systemPrompt {
		t.Fatal("unknown operational request did not retain operational prompt")
	}
	if got, want := len(tools), len(ToolsForPermissions(nil)); got != want {
		t.Fatalf("fallback catalog has %d tools, want all %d authorized tools", got, want)
	}
}

func TestToolsForMessageToolCatalogRequestKeepsFullAuthorizedCatalog(t *testing.T) {
	tools, prompt := toolsForMessage(nil, nil, "فهرست کامل ابزارهای MCP را نشان بده")
	if prompt != systemPrompt {
		t.Fatal("tool catalog request did not use the operational prompt")
	}
	if got, want := len(tools), len(ToolsForPermissions(nil)); got != want {
		t.Fatalf("tool catalog request returned %d tools, want all %d authorized tools", got, want)
	}
}

func TestToolsForMessageGeneralQuestionDoesNotExposeOperationalTools(t *testing.T) {
	tools, prompt := toolsForMessage(nil, nil, "What is BGP and how does path selection work?")
	if len(tools) != 0 || prompt != conversationPrompt {
		t.Fatalf("general question route = %d tools, prompt %q", len(tools), prompt)
	}
}

func TestToolsForMessagePreservesPermissionFiltering(t *testing.T) {
	perms := map[string]bool{models.PermDevicesView: true}
	tools, _ := toolsForMessage(perms, nil, "وضعیت سرور را بررسی کن")
	requireToolNames(t, tools, "list_devices", "query_device")
	forbidToolNames(t, tools, "install_software", "propose_script", "propose_bulk_deploy")
}
