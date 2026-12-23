// Package desktoputil provides small filesystem and text helpers shared by the
// VPN Hub desktop shell. Every helper is deliberately dependency-free so that
// it can be unit tested with t.TempDir() only.
package desktoputil

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// EnsureDir creates dir (and parents) when it does not exist yet.
func EnsureDir(dir string) error {
	if dir == "" {
		return fmt.Errorf("desktoputil: empty directory")
	}
	return os.MkdirAll(dir, 0o755)
}

// ReadJSON decodes the JSON document stored in file into out.
// A missing file is reported as an error; callers decide whether that is fatal.
func ReadJSON(file string, out any) error {
	data, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, out)
}

// WriteTextAtomic writes text to file via a temporary file plus rename so that
// readers never observe a half written document. On Windows the destination may
// still be locked by a virus scanner or another process, so the rename is
// retried a few times before giving up.
func WriteTextAtomic(file string, text string) error {
	dir := filepath.Dir(file)
	if err := EnsureDir(dir); err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.tmp-%d", file, os.Getpid())
	if err := os.WriteFile(tmp, []byte(text), 0o600); err != nil {
		return err
	}
	if err := renameWithRetry(tmp, file); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// WriteJSONAtomic marshals v as indented JSON and writes it atomically.
func WriteJSONAtomic(file string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return WriteTextAtomic(file, string(data))
}

// renameWithRetry replaces dst with src, retrying a few times when Windows
// refuses the operation because the destination is momentarily locked.
func renameWithRetry(src, dst string) error {
	const attempts = 3
	var err error
	for i := 0; i < attempts; i++ {
		if err = os.Rename(src, dst); err == nil {
			return nil
		}
		time.Sleep(60 * time.Millisecond)
	}
	return err
}
