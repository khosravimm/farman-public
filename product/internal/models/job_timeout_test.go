package models

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestJobTimeoutValidation(t *testing.T) {
	for _, valid := range []int{MinJobTimeoutSec, 30, DefaultJobTimeoutSec, 3600, 86400, 1_000_000} {
		if err := ValidateJobTimeout(valid); err != nil {
			t.Errorf("ValidateJobTimeout(%d) unexpected error: %v", valid, err)
		}
		got, err := NormalizeJobTimeout(valid)
		if err != nil || got != valid {
			t.Errorf("NormalizeJobTimeout(%d) = (%d, %v), want (%d, nil)", valid, got, err, valid)
		}
	}

	// Zero is a valid explicit policy value (Unlimited), while legacy normalization
// still maps an omitted zero-valued struct field to the historical default.
	if err := ValidateJobTimeout(0); err != nil {
		t.Fatalf("ValidateJobTimeout(0) = %v, want Unlimited accepted", err)
	}
	if got, err := NormalizeJobTimeout(0); err != nil || got != DefaultJobTimeoutSec {
		t.Errorf("NormalizeJobTimeout(0) = (%d, %v), want (%d, nil)", got, err, DefaultJobTimeoutSec)
	}

	// Negative and sub-minimum finite values are rejected; there is no product maximum.
	for _, bad := range []int{-60, -1, 1, 4} {
		if err := ValidateJobTimeout(bad); err == nil {
			t.Errorf("ValidateJobTimeout(%d) expected error, got nil", bad)
		}
		if _, err := NormalizeJobTimeout(bad); err == nil {
			t.Errorf("NormalizeJobTimeout(%d) expected error, got nil", bad)
		}
	}
}

// An optional timeout_sec in a request body: omitted takes the caller's
// fallback; explicit zero is Unlimited, while null, fractions and strings are refused.
func TestOptionalTimeoutSecJSON(t *testing.T) {
	type body struct {
		Name       string             `json:"name"`
		TimeoutSec OptionalTimeoutSec `json:"timeout_sec"`
	}
	decode := func(raw string) (body, error) {
		var b body
		err := json.Unmarshal([]byte(raw), &b)
		return b, err
	}

	b, err := decode(`{"name":"x"}`)
	if err != nil || b.TimeoutSec.Set || b.TimeoutSec.Resolve(DefaultJobTimeoutSec) != DefaultJobTimeoutSec {
		t.Fatalf("omitted: %+v, %v; want unset, falling back to the default", b.TimeoutSec, err)
	}
	if got := b.TimeoutSec.Resolve(14400); got != 14400 {
		t.Fatalf("omitted resolves to %d, want the caller's fallback 14400", got)
	}
	for raw, want := range map[string]int{
		`{"timeout_sec":0}`:             0,
		`{"timeout_sec":5}`:             5,
		`{"timeout_sec":7200}`:          7200,
		`{"timeout_sec":86400}`:         86400,
		`{"timeout_sec":1000000}`:       1000000,
		`{"TIMEOUT_SEC":3600}`:          3600, // Go matches keys regardless of case
		`{"timeout_sec": 600 }`:         600,
		`{"name":"x","timeout_sec":60}`: 60,
	} {
		b, err := decode(raw)
		if err != nil || !b.TimeoutSec.Set || b.TimeoutSec.Resolve(DefaultJobTimeoutSec) != want {
			t.Errorf("%s: %+v, %v; want %d", raw, b.TimeoutSec, err, want)
		}
	}
	for _, raw := range []string{
		`{"timeout_sec":null}`,
		`{"timeout_sec":-1}`,
		`{"timeout_sec":4}`,
		`{"timeout_sec":600.5}`,
		`{"timeout_sec":1800.0}`, // whole seconds as integers, as edit proposals require
		`{"timeout_sec":1.2e3}`,
		`{"timeout_sec":"600"}`,
		`{"timeout_sec":true}`,
		`{"timeout_sec":[600]}`,
		`{"timeout_sec":{"v":600}}`,
		`{"timeout_sec":600,"timeout_sec":600}`,
		`{"timeout_sec":60,"TIMEOUT_SEC":86400}`,
	} {
		_, err := decode(raw)
		var timeoutErr *TimeoutSecError
		if !errors.As(err, &timeoutErr) {
			t.Errorf("%s: err = %v, want a TimeoutSecError", raw, err)
		}
	}
}

func TestValidateScheduleTimeout(t *testing.T) {
	base := Task{ScheduleKind: ScheduleInterval, IntervalSec: 3600, Timezone: "UTC"}

	tDefault := base
	if err := ValidateSchedule(&tDefault); err != nil {
		t.Fatalf("default timeout: %v", err)
	}
	if tDefault.TimeoutSec != DefaultJobTimeoutSec {
		t.Fatalf("default TimeoutSec = %d, want %d", tDefault.TimeoutSec, DefaultJobTimeoutSec)
	}

	tCustom := base
	tCustom.TimeoutSec = 7200
	if err := ValidateSchedule(&tCustom); err != nil {
		t.Fatalf("custom timeout: %v", err)
	}
	if tCustom.TimeoutSec != 7200 {
		t.Fatalf("custom TimeoutSec = %d, want 7200", tCustom.TimeoutSec)
	}

	tLong := base
	tLong.TimeoutSec = 86401
	if err := ValidateSchedule(&tLong); err != nil {
		t.Fatalf("timeout above former 24h ceiling: %v", err)
	}

	for _, bad := range []int{-1, 4} {
		tk := base
		tk.TimeoutSec = bad
		if err := ValidateSchedule(&tk); err == nil || !strings.Contains(err.Error(), "timeout_sec") {
			t.Errorf("ValidateSchedule(TimeoutSec=%d) err = %v, want timeout_sec error", bad, err)
		}
	}
}

func TestPolicyReviewSealIncludesTaskTimeout(t *testing.T) {
	r1 := PolicyReview{
		Policy: Policy{ID: "p1", Name: "Backups"},
		Tasks:  []Task{{ID: "t1", Name: "Nightly backup", Shell: ShellBash, Script: "backup.sh", ScheduleKind: ScheduleDaily, RunAtMinute: 120, TimeoutSec: 600}},
	}
	r2 := PolicyReview{
		Policy: Policy{ID: "p1", Name: "Backups"},
		Tasks:  []Task{{ID: "t1", Name: "Nightly backup", Shell: ShellBash, Script: "backup.sh", ScheduleKind: ScheduleDaily, RunAtMinute: 120, TimeoutSec: 7200}},
	}
	r1.Seal()
	r2.Seal()
	if r1.Fingerprint == "" || r2.Fingerprint == "" {
		t.Fatal("expected non-empty fingerprints")
	}
	if r1.Fingerprint == r2.Fingerprint {
		t.Fatalf("changing Task.TimeoutSec must change PolicyReview fingerprint (both %s)", r1.Fingerprint)
	}
}

func TestEditTaskAllowsTimeoutSec(t *testing.T) {
	changes := &EditChanges{Fields: map[string]json.RawMessage{"timeout_sec": json.RawMessage(`3600`)}}
	if err := ValidateEditChanges(EditTask, changes); err != nil {
		t.Fatalf("ValidateEditChanges(EditTask, timeout_sec) failed: %v", err)
	}
}
