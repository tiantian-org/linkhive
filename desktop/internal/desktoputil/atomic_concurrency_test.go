package desktoputil

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestWriteTextAtomicConcurrentSameTarget(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "config.json")
	payloads := make([]string, 10)
	for i := range payloads {
		payloads[i] = fmt.Sprintf(`{"writer":%d,"data":"%s"}`, i, strings.Repeat(fmt.Sprintf("w%d", i), 500))
	}

	errs := make(chan error, len(payloads))
	var wg sync.WaitGroup
	for _, p := range payloads {
		wg.Add(1)
		go func(text string) {
			defer wg.Done()
			errs <- WriteTextAtomic(target, text)
		}(p)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent WriteTextAtomic failed: %v", err)
		}
	}

	data, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read final file: %v", err)
	}
	got := string(data)
	found := false
	for _, p := range payloads {
		if got == p {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("final file content is not one complete payload (len=%d, prefix=%q)", len(got), got[:min(80, len(got))])
	}
}
