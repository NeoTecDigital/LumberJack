package persist

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/NeoTecDigital/LumberJack/types"
)

func TestSegmentDirSyncFailureLeavesACommitRetryable(t *testing.T) {
	path := statePathIn(t)
	log, _, err := Open(path, testConfig(types.HotSyncCommit), NoHook{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Abandon()

	// Allow create and unlink, but not the directory open inside syncDir.
	dir := filepath.Dir(path)
	if err := os.Chmod(dir, 0300); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0700)
	if f, err := os.Open(dir); err == nil {
		f.Close()
		t.Skip("directory read permissions are not enforced for this process")
	}
	first := log.Stage([]byte("first"))
	err = log.Commit(first)
	var cause *os.PathError
	if !errors.As(err, &cause) || cause.Path != dir || !errors.Is(cause, os.ErrPermission) || !log.Behind() {
		t.Fatalf("commit: %v, behind: %v", err, log.Behind())
	}
	if _, err := os.Lstat(segmentPath(path, first)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("failed segment still present or inaccessible: %v", err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := log.Commit(0); err != nil || log.Behind() {
		t.Fatalf("retry: %v, behind: %v", err, log.Behind())
	}
	log.Abandon()
	if _, err := createSegment(path, first); !errors.Is(err, os.ErrExist) {
		t.Fatalf("overlapping create: %v", err)
	}
	if records, next := recovered(t, path, 0); bodies(records) != "1:first" || next != 2 {
		t.Fatalf("recovered %q, next %d", bodies(records), next)
	}
}
