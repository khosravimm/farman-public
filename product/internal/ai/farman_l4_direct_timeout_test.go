package ai

import "testing"

func TestFarmanL4DefaultTimeoutFollowsOperationalPolicy(t *testing.T) {
	cases := []struct {
		cap, want int
		bad       bool
	}{
		{600, 600, false}, {7200, 7200, false}, {0, 0, false},
		{1000000, 1000000, false}, {-1, 0, true}, {1, 0, true},
	}
	for _, tc := range cases {
		got, err := farmanL4DefaultTimeout(tc.cap)
		if (err != nil) != tc.bad || got != tc.want {
			t.Fatalf("cap=%d got=%d err=%v want=%d bad=%v", tc.cap, got, err, tc.want, tc.bad)
		}
	}
}
