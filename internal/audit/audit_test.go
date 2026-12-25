package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/h4-labs/asar-census/internal/asar"
	"github.com/h4-labs/asar-census/internal/fuses"
)

func TestEvaluateFusesDetectsBypassAndCVE(t *testing.T) {
	var raw []byte
	raw = append(raw, make([]byte, 32)...)
	raw = append(raw, fuses.Sentinel...)
	// RunAsNode=1, CookieEnc=0, NodeOpts=1, Inspect=1, AsarIntegrity=1, OnlyLoadAsar=0, V8Snap=0, FileProto=1, Wasm=1
	raw = append(raw, 1, 9)
	raw = append(raw, []byte("101110011")...)
	raw = append(raw, []byte(" Electron/39.8.7 ")...)

	rep := &AppReport{Target: "demo.exe"}
	EvaluateFuses(rep, fuses.ScanBytes("demo.exe", raw))

	got := map[string]bool{}
	for _, f := range rep.Findings {
		got[f.RuleID] = true
	}
	for _, want := range []string{"FUSE-CVE-2026-70597", "FUSE-001", "FUSE-002", "FUSE-003", "FUSE-004", "FUSE-005", "FUSE-006"} {
		if !got[want] {
			t.Errorf("expected %s to fire, got %+v", want, got)
		}
	}
}

func TestAuditAsarDetectsIssuesAndRedactsSecrets(t *testing.T) {
	canary := "ghp_" + "Z1x2C3v4B5n6M7a8S9d0F1g2H3j4K5l6"
	raw, err := asar.Build(map[string][]byte{
		"main.js": []byte(`
			const win = new BrowserWindow({ webPreferences: { nodeIntegration: true, contextIsolation: false, sandbox: false, webSecurity: false } });
			shell.openExternal(userInput);
			const tok = "` + canary + `";
		`),
		"preload.js":                    []byte(`contextBridge.exposeInMainWorld('api', { ipcRenderer });`),
		"node_modules/ignored/index.js": []byte(`const x = { nodeIntegration: true };`),
	})
	if err != nil {
		t.Fatal(err)
	}
	a, err := asar.OpenBytes("app.asar", raw)
	if err != nil {
		t.Fatal(err)
	}
	rep := &AppReport{Target: "app.asar"}
	AuditAsar(rep, a)

	serialized, _ := json.Marshal(rep)
	if strings.Contains(string(serialized), canary) {
		t.Fatal("raw secret leaked into audit report!")
	}
	got := map[string]int{}
	for _, f := range rep.Findings {
		got[f.RuleID]++
	}
	for _, want := range []string{"ASAR-001", "ASAR-002", "ASAR-003", "ASAR-004", "ASAR-005", "ASAR-006", "ASAR-007"} {
		if got[want] != 1 {
			t.Errorf("expected %s count=1, got %d (all=%+v)", want, got[want], got)
		}
	}
}

func TestOpenExternalWindowAndTraversalAndDisabledIntegrity(t *testing.T) {
	// An unrelated https:// URL far away from shell.openExternal must NOT silence ASAR-005.
	src := `const docs = "https://example.com/docs";` + strings.Repeat(" ", 400) + `shell.openExternal(req.url);`
	rep := &AppReport{Target: "bundle.js"}
	AuditSourceBytes(rep, "main.js", []byte(src))
	if rep.HighCount != 1 || rep.Findings[0].RuleID != "ASAR-005" {
		t.Fatalf("expected ASAR-005 on unvalidated call far from https:, got %+v", rep.Findings)
	}

	// Validated nearby call should not fire ASAR-005.
	safe := `const u = new URL(raw); if (u.protocol === "https:") { shell.openExternal(u.toString()); }`
	rep2 := &AppReport{Target: "safe.js"}
	AuditSourceBytes(rep2, "safe.js", []byte(safe))
	if len(rep2.Findings) != 0 {
		t.Fatalf("expected no findings for validated openExternal, got %+v", rep2.Findings)
	}

	// Traversal package.json main triggers ASAR-010; node_modules paths with both separators are skipped.
	if isScannableFile(`node_modules/pkg/index.js`) || isScannableFile(`pkg\node_modules\sub\a.js`) {
		t.Fatal("expected node_modules paths to be skipped")
	}
	if !isScannableFile("src/main.cjs") || isScannableFile("assets/logo.png") {
		t.Fatal("unexpected isScannableFile classification")
	}
	rep3 := &AppReport{Target: "app.asar"}
	AuditSourceBytes(rep3, "package.json", []byte(`{"name":"demo","main":"../escape/index.js"}`))
	if len(rep3.Findings) != 1 || rep3.Findings[0].RuleID != "ASAR-010" {
		t.Fatalf("expected ASAR-010, got %+v", rep3.Findings)
	}

	// FUSE-007 fires when EnableEmbeddedAsarIntegrityValidation is disabled.
	var raw []byte
	raw = append(raw, make([]byte, 16)...)
	raw = append(raw, fuses.Sentinel...)
	raw = append(raw, 1, 9)
	raw = append(raw, []byte("010000101")...)
	rep4 := &AppReport{Target: "app.exe"}
	EvaluateFuses(rep4, fuses.ScanBytes("app.exe", raw))
	found007 := false
	for _, f := range rep4.Findings {
		if f.RuleID == "FUSE-007" {
			found007 = true
		}
	}
	if !found007 {
		t.Fatalf("expected FUSE-007, got %+v", rep4.Findings)
	}
}

func TestScanTargetSingleFilesAndMacOSBundle(t *testing.T) {
	dir := t.TempDir()
	// Single .asar with sibling unpacked app/ dir -> ASAR-008
	resDir := filepath.Join(dir, "resources")
	if err := os.MkdirAll(filepath.Join(resDir, "app"), 0o700); err != nil {
		t.Fatal(err)
	}
	rawAsar, _ := asar.Build(map[string][]byte{"package.json": []byte(`{"name":"ok","main":"index.js"}`)})
	asarPath := filepath.Join(resDir, "app.asar")
	if err := os.WriteFile(asarPath, rawAsar, 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := ScanTarget(asarPath)
	if err != nil {
		t.Fatal(err)
	}
	if rep.MediumCount != 1 || rep.Findings[0].RuleID != "ASAR-008" {
		t.Fatalf("expected ASAR-008 for sibling app/, got %+v", rep.Findings)
	}

	// Single binary file
	var bin []byte
	bin = append(bin, make([]byte, 16)...)
	bin = append(bin, fuses.Sentinel...)
	bin = append(bin, 1, 9)
	bin = append(bin, []byte("010011101")...)
	binPath := filepath.Join(dir, "helper.bin")
	if err := os.WriteFile(binPath, bin, 0o600); err != nil {
		t.Fatal(err)
	}
	repBin, err := ScanTarget(binPath)
	if err != nil {
		t.Fatal(err)
	}
	if repBin.Fuses == nil || !repBin.Fuses.Found || len(repBin.Findings) != 0 {
		t.Fatalf("expected clean hardened binary, got %+v", repBin.Findings)
	}

	// macOS .app bundle with integrity fuse enabled and missing ElectronAsarIntegrity in Info.plist -> ASAR-009
	macApp := filepath.Join(dir, "Sample.app")
	if err := os.MkdirAll(filepath.Join(macApp, "Contents", "MacOS"), 0o700); err != nil {
		t.Fatal(err)
	}
	var macBin []byte
	macBin = append(macBin, make([]byte, 1<<20)...)
	macBin = append(macBin, fuses.Sentinel...)
	macBin = append(macBin, 1, 9)
	macBin = append(macBin, []byte("010011101")...)
	if err := os.WriteFile(filepath.Join(macApp, "Contents", "MacOS", "Sample"), macBin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(macApp, "Contents", "Info.plist"), []byte(`<plist><dict><key>CFBundleName</key><string>Sample</string></dict></plist>`), 0o644); err != nil {
		t.Fatal(err)
	}
	repMac, err := ScanTarget(macApp)
	if err != nil {
		t.Fatal(err)
	}
	found009 := false
	for _, f := range repMac.Findings {
		if f.RuleID == "ASAR-009" {
			found009 = true
		}
	}
	if !found009 {
		t.Fatalf("expected ASAR-009 on macOS bundle lacking ElectronAsarIntegrity, got %+v", repMac.Findings)
	}

	if _, err := ScanTarget(filepath.Join(dir, "does-not-exist")); err == nil {
		t.Fatal("expected error for missing target")
	}
}

func TestAsar009HeaderHashValidationAndPlaceholderFilter(t *testing.T) {
	dir := t.TempDir()
	macApp := filepath.Join(dir, "HashCheck.app")
	resDir := filepath.Join(macApp, "Contents", "Resources")
	if err := os.MkdirAll(filepath.Join(macApp, "Contents", "MacOS"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(resDir, 0o700); err != nil {
		t.Fatal(err)
	}
	var macBin []byte
	macBin = append(macBin, make([]byte, 1<<20)...)
	macBin = append(macBin, fuses.Sentinel...)
	macBin = append(macBin, 1, 9)
	macBin = append(macBin, []byte("010011101")...)
	if err := os.WriteFile(filepath.Join(macApp, "Contents", "MacOS", "HashCheck"), macBin, 0o755); err != nil {
		t.Fatal(err)
	}
	rawAsar, _ := asar.Build(map[string][]byte{"package.json": []byte(`{"name":"ok","main":"index.js"}`)})
	if err := os.WriteFile(filepath.Join(resDir, "app.asar"), rawAsar, 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := asar.OpenBytes("app.asar", rawAsar)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Wrong hash -> CRITICAL ASAR-009
	badPlist := `<plist><dict><key>ElectronAsarIntegrity</key><dict><key>Resources/app.asar</key><dict><key>hash</key><string>` + strings.Repeat("a", 64) + `</string></dict></dict></dict></plist>`
	if err := os.WriteFile(filepath.Join(macApp, "Contents", "Info.plist"), []byte(badPlist), 0o644); err != nil {
		t.Fatal(err)
	}
	repBad, err := ScanTarget(macApp)
	if err != nil {
		t.Fatal(err)
	}
	if repBad.CriticalCount != 1 || repBad.Findings[0].RuleID != "ASAR-009" {
		t.Fatalf("expected CRITICAL ASAR-009 on hash mismatch, got %+v", repBad.Findings)
	}

	// 2. Exact header hash -> zero ASAR-009 findings
	goodPlist := strings.ReplaceAll(badPlist, strings.Repeat("a", 64), a.HeaderHash)
	if err := os.WriteFile(filepath.Join(macApp, "Contents", "Info.plist"), []byte(goodPlist), 0o644); err != nil {
		t.Fatal(err)
	}
	repGood, err := ScanTarget(macApp)
	if err != nil {
		t.Fatal(err)
	}
	if len(repGood.Findings) != 0 {
		t.Fatalf("expected 0 findings on matching ElectronAsarIntegrity hash, got %+v", repGood.Findings)
	}

	// 3. Placeholder/low-entropy tokens must not fire ASAR-007
	repPH := &AppReport{Target: "docs.js"}
	AuditSourceBytes(repPH, "docs.js", []byte(`const k1 = "ghp_example12345678901234567890"; const k2 = "sk-`+strings.Repeat("a", 32)+`";`))
	if len(repPH.Findings) != 0 {
		t.Fatalf("expected placeholder tokens filtered, got %+v", repPH.Findings)
	}
}
