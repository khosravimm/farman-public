package store

import (
	"crypto/sha256"
	"fmt"
	"testing"
)

func TestFarmanMigration48PreservesLiveChecksum(t *testing.T) {
	const want = "863f1cce89ef1fb174ec408462528f8f7291db0ceeaecfaa3e41c0c653fa51c5"
	if got := fmt.Sprintf("%x", sha256.Sum256([]byte(migrationV48SQL))); got != want {
		t.Fatalf("migration 48 historical checksum = %s; want %s", got, want)
	}
}
