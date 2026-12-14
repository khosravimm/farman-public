package models

import "testing"

func TestFarmanVersionCapabilityFloor(t *testing.T) {
	for _, tc := range []struct {
		reported, minimum string
		want bool
	}{
		{"0.13.3-farman.3", MinAgentVersionAutonomy, true},
		{"0.13.3-farman.3", MinAgentVersionScriptVars, true},
		{"0.13.3-farman.3", MinAgentVersionPython, true},
		{"0.13.3-farman.3", MinAgentVersionServiceChecks, true},
		{"0.13.3-farman.3", "0.13.2", true},
		{"0.13.3-farman.3", "0.13.3", false},
		{"0.13.3-farman.3", "0.14.0", false},
		{"0.13.3-farman.3", "garbage", false},
		{"0.13.3-farman.4", MinAgentVersionAutonomy, true},
		{"0.13.3-farman.4", "0.13.2", true},
		{"0.13.3-farman.4", "0.13.3", false},
		{"0.13.3-farman.5", MinAgentVersionAutonomy, true},
		{"0.13.3-farman.5", MinAgentVersionScriptVars, true},
		{"0.13.3-farman.5", MinAgentVersionPython, true},
		{"0.13.3-farman.5", MinAgentVersionServiceChecks, true},
		{"0.13.3-farman.5", "0.13.2", true},
		{"0.13.3-farman.5", "0.13.3", false},
		{"0.13.3-farman.5.lab.123456789abc", "0.10.0", false},
		{"0.13.3-farman.6", "0.10.0", true},
		{"0.13.3-farman.6", "0.13.3", false},
		{"0.13.3-farman.6.lab.abcdef", "0.10.0", false},
		{"0.13.3-farman.7", "0.10.0", true},
		{"0.13.3-farman.7", "0.13.3", false},
		{"0.13.3-farman.7.lab.abcdef", "0.10.0", false},
		{"0.13.3-farman.03", "0.10.0", false},
		{"0.13.3-farman.3-extra", "0.10.0", false},
		{"99.99.99-farman.3", "0.10.0", false},
		{"0.9.9", "0.10.0", false},
		{"0.10.0", "0.10.0", true},
		{"0.13.2", "0.13.2", true},
		{"0.13.3-rc1", "0.10.0", false},
		{"unknown", "0.10.0", false},
		{"", "0.10.0", false},
	} {
		if got := AgentVersionAtLeast(tc.reported, tc.minimum); got != tc.want {
			t.Errorf("AgentVersionAtLeast(%q, %q) = %v, want %v", tc.reported, tc.minimum, got, tc.want)
		}
	}
}
