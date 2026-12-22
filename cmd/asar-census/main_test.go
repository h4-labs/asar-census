package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/h4-labs/asar-census/internal/asar"
	"github.com/h4-labs/asar-census/internal/fuses"
)

func TestCLIDemoScanCensusAndSARIF(t *testing.T) {
	var out, errBuf bytes.Buffer
	if rc := run([]string{"version"}, &out, &errBuf); rc != 0 || !strings.Contains(out.String(), version) {
		t.Fatalf("version failed: rc=%d out=%q", rc, out.String())
	}
	out.Reset()
	if rc := run([]string{"demo"}, &out, &errBuf); rc != 0 || !strings.Contains(out.String(), "FUSE-004") || !strings.Contains(out.String(), "ASAR-001") {
		t.Fatalf("demo failed: rc=%d out=%q", rc, out.String())
	}

	root := t.TempDir()
	appDir := filepath.Join(root, "AcmeApp")
	if err := os.MkdirAll(filepath.Join(appDir, "resources", "app"), 0o700); err != nil {
		t.Fatal(err)
	}
	var bin []byte
	bin = append(bin, make([]byte, 1<<20)...)
	bin = append(bin, fuses.Sentinel...)
	bin = append(bin, 1, 9)
	bin = append(bin, []byte("100010001")...)
	bin = append(bin, []byte(" Electron/40.1.0 ")...)
	if err := os.WriteFile(filepath.Join(appDir, "AcmeApp.exe"), bin, 0o600); err != nil {
		t.Fatal(err)
	}
	rawAsar, _ := asar.Build(map[string][]byte{
		"main.js": []byte(`new BrowserWindow({ webPreferences: { nodeIntegration: true } });`),
	})
	if err := os.WriteFile(filepath.Join(appDir, "resources", "app.asar"), rawAsar, 0o600); err != nil {
		t.Fatal(err)
	}

	sarifOut := filepath.Join(t.TempDir(), "res.sarif")
	out.Reset()
	if rc := run([]string{"scan", "--format", "sarif", "--out", sarifOut, "--fail-on", "critical", appDir}, &out, &errBuf); rc != 1 {
		t.Fatalf("expected rc=1 on critical finding, got %d (stderr=%s)", rc, errBuf.String())
	}
	sb, err := os.ReadFile(sarifOut)
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(sb, &parsed); err != nil || parsed["version"] != "2.1.0" {
		t.Fatalf("invalid SARIF output: err=%v doc=%s", err, string(sb))
	}

	out.Reset()
	if rc := run([]string{"census", root}, &out, &errBuf); rc != 0 || !strings.Contains(out.String(), "AcmeApp") || !strings.Contains(out.String(), "40.1.0") {
		t.Fatalf("census failed: rc=%d out=%q err=%q", rc, out.String(), errBuf.String())
	}
}
