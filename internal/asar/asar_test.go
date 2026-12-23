package asar

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBuildOpenAndReadRoundTrip(t *testing.T) {
	raw, err := Build(map[string][]byte{
		"package.json":   []byte(`{"name":"demo-electron","main":"main.js"}`),
		"src/main.js":    []byte(`console.log("hello");`),
		"src/preload.js": []byte(`const { contextBridge } = require('electron');`),
	})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	a, err := OpenBytes("mem.asar", raw)
	if err != nil {
		t.Fatalf("OpenBytes: %v", err)
	}
	if len(a.Entries) != 3 {
		t.Fatalf("expected 3 entries, got %d", len(a.Entries))
	}
	found := false
	for _, e := range a.Entries {
		if e.Path == "src/main.js" {
			got, err := a.ReadFile(e, 0)
			if err != nil || string(got) != `console.log("hello");` {
				t.Fatalf("ReadFile(src/main.js) = %q err=%v", string(got), err)
			}
			found = true
		}
	}
	if !found {
		t.Fatal("src/main.js not found in ASAR entries")
	}

	// Disk round-trip.
	p := filepath.Join(t.TempDir(), "app.asar")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	da, err := Open(p)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer da.Close()
	if len(da.Entries) != 3 {
		t.Fatalf("disk Open entries = %d, want 3", len(da.Entries))
	}
}

func TestOpenRejectsMalformedHeaders(t *testing.T) {
	if _, err := OpenBytes("short.asar", []byte{1, 2, 3}); err == nil {
		t.Fatal("expected error on truncated ASAR")
	}
	bad := make([]byte, 32)
	bad[0] = 99 // invalid pickle size
	if _, err := OpenBytes("bad.asar", bad); err == nil {
		t.Fatal("expected error on invalid pickle size")
	}
}
