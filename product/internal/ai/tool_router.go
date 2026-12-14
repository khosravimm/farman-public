package ai

import (
	"strings"
	"unicode"
)

// conversationPrompt is deliberately small: ordinary conversation must not
// pay the CPU cost of serializing the entire RMM tool catalog into every turn.
const conversationPrompt = `You are Farman's conversational assistant. Reply in the user's language and keep ordinary conversation natural and concise. You do not have live device data or operational tools in this turn. Never claim to have inspected a device, read live logs, changed settings, or executed an action unless an authorized tool result confirms it. If the user asks for live Farman data or an operation, explain briefly that you need the relevant operational tools and ask for the target or task details.`

type toolRouteRule struct {
	keywords []string
	names    []string
}

// These rules select a small, permission-filtered subset of the existing tool
// catalog. Unknown operational requests deliberately fall back to the full
// authorized catalog rather than silently losing a capability.
var toolRouteRules = []toolRouteRule{
	{
		keywords: []string{"دستگاه", "سیستم", "سرور", "کلاینت", "ماشین", "ایجنت", "عامل", "وضعیت", "آنلاین", "آفلاین", "سلامت", "health", "uptime", "فعال", "غیرفعال", "device", "devices", "computer", "host", "agent", "server", "system", "client", "machine", "status", "online", "offline"},
		names:    []string{"list_devices", "query_device"},
	},
	{
		keywords: []string{"پردازنده", "cpu", "رم", "ram", "حافظه", "memory", "دیسک", "disk", "شبکه", "network", "فرآیند", "پروسس", "process", "سرویس", "service", "سخت افزار", "نرم افزار", "سیستم عامل", "os", "operating system", "hardware", "software", "inventory", "موجودی"},
		names:    []string{"list_devices", "get_inventory", "query_device"},
	},
	{
		keywords: []string{"فلیت", "fleet", "ناوگان", "خلاصه ناوگان", "fleet summary", "تعداد دستگاه", "تعداد سیستم"},
		names:    []string{"fleet_summary", "list_devices"},
	},
	{
		keywords: []string{"سایت", "گروه", "شرکت", "مشتری", "واحد", "دپارتمان", "department", "client", "clients", "site", "sites", "group", "groups", "company"},
		names:    []string{"list_org", "list_devices"},
	},
	{
		keywords: []string{"موجودی", "گزارش", "نصب شده", "نرم افزارهای نصب", "inventory", "report", "export", "csv", "اکسل", "installed software", "hardware inventory"},
		names:    []string{"inventory_report", "export_inventory", "fleet_summary", "list_devices", "get_inventory"},
	},
	{
		keywords: []string{"job", "jobs", "وظیفه", "کار", "خروجی", "نتیجه اجرا", "لغو", "cancel", "job status", "شناسه job", "job id", "execution result"},
		names:    []string{"get_job_status", "cancel_job", "list_devices"},
	},
	{
		keywords: []string{"patch", "patches", "وصله", "اصلاحیه", "بروزرسانی امنیتی", "به روز رسانی امنیتی", "security update", "patch policy", "سیاست وصله"},
		names:    []string{"list_patches", "install_patches", "list_patch_policies", "propose_patch_policy", "propose_patch_policy_edit", "get_editable_object", "list_devices"},
	},
	{
		keywords: []string{"check", "checks", "چک", "مانیتور", "پایش", "هشدار", "alert", "monitor", "monitoring", "قانون هشدار", "trigger"},
		names:    []string{"list_checks", "propose_check", "propose_check_edit", "get_editable_object", "list_devices"},
	},
	{
		keywords: []string{"task", "tasks", "زمان بندی", "زمانبندی", "زمان بندي", "scheduled", "schedule", "وظیفه زمان", "کار زمان بندی"},
		names:    []string{"list_tasks", "propose_task", "propose_task_edit", "get_editable_object", "list_devices"},
	},
	{
		keywords: []string{"policy", "policies", "سیاست", "پالیسی", "خط مشی", "دستورالعمل"},
		names:    []string{"list_policies", "propose_policy", "propose_policy_edit", "get_editable_object", "list_patch_policies", "propose_patch_policy", "propose_patch_policy_edit", "list_devices"},
	},
	{
		keywords: []string{"script", "اسکریپت", "متغیر", "variable", "library script", "کتابخانه", "preapproved", "پیش تایید", "روتین", "routine"},
		names:    []string{"list_scripts", "list_script_variables", "propose_library_script", "propose_script_variable", "propose_script", "propose_bulk_deploy", "propose_script_edit", "list_preapproved_actions", "run_preapproved_action", "get_editable_object", "list_devices"},
	},
	{
		keywords: []string{"audit", "ممیزی", "لاگ", "لاگ ها", "رویداد", "رخداد", "سوابق", "history", "event", "events", "logs", "audit log"},
		names:    []string{"query_audit", "export_audit", "query_device", "list_devices"},
	},
	{
		keywords: []string{"سایت", "گروه", "شرکت", "مشتری", "واحد", "دپارتمان", "department", "client", "clients", "site", "sites", "group", "groups", "company", "move", "جابجا", "انتقال", "حذف دستگاه", "delete device"},
		names:    []string{"list_org", "propose_move_devices", "propose_delete_devices", "list_devices"},
	},
	{
		keywords: []string{"نصب", "حذف", "آپدیت", "بروزرسانی", "به روزرسانی", "به روز رسانی", "ارتقا", "upgrade", "update", "install", "uninstall", "package", "نرم افزار", "برنامه", "printer", "پرینتر", "چاپگر", "dns", "flush", "restart", "ریستارت", "راه اندازی مجدد", "reboot", "خاموش", "روشن", "اجرا", "execute", "run command"},
		names:    []string{"install_software", "uninstall_software", "restart_service", "install_printer", "flush_dns", "reboot_device", "propose_script", "propose_bulk_deploy", "list_preapproved_actions", "run_preapproved_action", "query_device", "list_devices", "get_inventory"},
	},
	{
		keywords: []string{"workspace", "فایل", "فایل ها", "پوشه", "file", "files", "directory", "folder", "upload", "download", "خواندن فایل", "ویرایش فایل", "terminal", "ترمینال", "دستور", "command", "shell", "کنسول", "desktop", "دسکتاپ", "l4", "سطح چهار", "اجرای مستقیم", "direct execution", "grant", "مجوز مستقیم"},
		names:    []string{"list_workspace_files", "propose_workspace_action", "list_l4_grant_status", "query_device", "propose_script", "get_job_status", "list_devices"},
	},
	{
		keywords: []string{"تنظیمات", "پیکربندی", "config", "configuration", "setting", "settings", "ویرایش", "edit", "change settings"},
		names:    []string{"get_editable_object", "propose_script_edit", "propose_check_edit", "propose_task_edit", "propose_policy_edit", "propose_patch_policy_edit"},
	},
}

var fullToolCatalogKeywords = []string{
	"فهرست کامل ابزار", "فهرست ابزارها", "لیست ابزارها", "لیست ابزار", "همه ابزارها", "تمام ابزارها",
	"available tools", "list tools", "all tools", "tool catalog", "tool list", "tool calling", "function calling",
}

var operationalSignals = []string{
	"بررسی", "بررسی کن", "چک کن", "وضعیت", "اجرا", "نصب", "حذف", "آپدیت", "بروزرسانی", "به روزرسانی", "راه اندازی", "تنظیم", "پیکربندی", "تغییر", "انجام", "اصلاح", "دسترسی", "لیست", "فهرست", "گزارش", "جستجو", "ممیزی", "تست", "آزمون", "دستگاه", "سیستم", "سرور", "کلاینت", "ماشین", "سرویس", "شبکه", "فایل", "ترمینال", "دسکتاپ", "پالیسی", "وظیفه", "job", "device", "system", "server", "client", "computer", "host", "agent", "status", "check", "inspect", "run", "install", "uninstall", "update", "upgrade", "configure", "change", "access", "list", "show", "report", "search", "audit", "test", "query", "inventory", "fleet", "network", "process", "service", "file", "terminal", "desktop", "policy", "task", "script", "patch", "monitor", "alert", "reboot", "restart", "delete", "move", "create", "export", "download", "upload", "settings", "edit", "workspace", "l4", "mcp", "firewall", "ابزار", "ابزارها", "tool", "tools", "function", "function calling", "tool calling", "ایجنتیک", "agentic",
}

var conversationalPhrases = map[string]bool{
	"سلام": true, "سلام خوبی": true, "سلام چطوری": true, "درود": true,
	"خوبی": true, "چطوری": true, "حال شما چطوره": true, "وقت بخیر": true,
	"صبح بخیر": true, "ظهر بخیر": true, "عصر بخیر": true, "شب بخیر": true,
	"ممنون": true, "مرسی": true, "سپاس": true, "خداحافظ": true,
	"hello": true, "hi": true, "hey": true, "how are you": true,
	"good morning": true, "good afternoon": true, "good evening": true,
	"thanks": true, "thank you": true, "bye": true, "goodbye": true,
}

var shortFollowUps = map[string]bool{
	"بله": true, "آره": true, "اره": true, "باشه": true, "اوکی": true,
	"تایید": true, "تایید کردم": true, "تایید شد": true, "موافقم": true, "موافقم ادامه بده": true, "انجام بده": true, "بله انجام بده": true, "ادامه بده": true, "اصلاح کن و ادامه بده": true, "اصلاح کن و تکمیل کن": true, "تکمیل کن": true,
	"ادامه": true, "برو جلو": true, "اصلاح کن": true, "همین": true,
	"yes": true, "y": true, "ok": true, "okay": true, "go ahead": true,
	"do it": true, "continue": true, "proceed": true, "confirmed": true,
	"approved": true, "fix it": true, "next": true,
}

func normalizeToolRouteText(s string) string {
	s = strings.ToLower(s)
	s = strings.NewReplacer("ي", "ی", "ى", "ی", "ك", "ک", "ۀ", "ه", "ة", "ه", "ـ", "", "‌", " ", "\u200c", " ").Replace(s)
	var b strings.Builder
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsSpace(r) {
			b.WriteRune(r)
		} else if unicode.IsMark(r) {
			continue
		} else {
			b.WriteByte(' ')
		}
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

func containsRouteTerm(text, term string) bool {
	if strings.Contains(term, " ") {
		return strings.Contains(text, term)
	}
	for _, word := range strings.Fields(text) {
		if word == term || (len([]rune(term)) >= 4 && strings.HasPrefix(word, term)) {
			return true
		}
	}
	return false
}

func containsAnyRouteTerm(text string, terms []string) bool {
	for _, term := range terms {
		if containsRouteTerm(text, term) {
			return true
		}
	}
	return false
}

func isConversationalMessage(content string) bool {
	return conversationalPhrases[normalizeToolRouteText(content)]
}

func isShortToolFollowUp(content string) bool {
	return shortFollowUps[normalizeToolRouteText(content)]
}

func recentUserIntent(history []Message) string {
	var parts []string
	for i := len(history) - 1; i >= 0 && len(parts) < 3; i-- {
		if history[i].Role == "user" && strings.TrimSpace(history[i].Content) != "" {
			parts = append(parts, history[i].Content)
		}
	}
	return strings.Join(parts, " ")
}

// toolsForMessage returns the authorized tool subset and the matching system
// prompt. Small talk/general questions use no operational tools. Short
// confirmations inherit the last user intent so "yes" or "continue" does not
// lose the tools needed by the preceding request.
func toolsForMessage(perms map[string]bool, history []Message, userContent string) ([]Tool, string) {
	if isConversationalMessage(userContent) {
		return nil, conversationPrompt
	}

	routeText := userContent
	if isShortToolFollowUp(userContent) {
		routeText = recentUserIntent(history)
	}
	routeText = normalizeToolRouteText(routeText)
	allowed := ToolsForPermissions(perms)
	if containsAnyRouteTerm(routeText, fullToolCatalogKeywords) {
		return allowed, systemPrompt
	}
	selected := make(map[string]bool)
	matched := false
	for _, rule := range toolRouteRules {
		if containsAnyRouteTerm(routeText, rule.keywords) {
			matched = true
			for _, name := range rule.names {
				selected[name] = true
			}
		}
	}

	if matched {
		out := make([]Tool, 0, len(selected))
		for _, tool := range allowed {
			if selected[tool.Function.Name] {
				out = append(out, tool)
			}
		}
		if len(out) > 0 {
			return out, systemPrompt
		}
		// A matched capability may still be denied by the user's permissions.
		// Do not widen access as a fallback.
		return nil, conversationPrompt
	}

	if containsAnyRouteTerm(routeText, operationalSignals) {
		return allowed, systemPrompt
	}
	return nil, conversationPrompt
}

[executed on device: lab-farman (1e27526f-7012-4c0b-a188-9b7c434a2f51)]