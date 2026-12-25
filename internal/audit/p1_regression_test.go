package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckMacOSInfoPlistIntegrity_DefaultAppAsarDistinguished(t *testing.T) {
	dir := t.TempDir()
	plist := filepath.Join(dir, "Info.plist")
	xml := `<plist><dict><key>ElectronAsarIntegrity</key><dict><key>Resources/default_app.asar</key><dict><key>algorithm</key><string>SHA256</string><key>hash</key><string>` + strings.Repeat("e", 64) + `</string></dict></dict></dict></plist>`
	if err := os.WriteFile(plist, []byte(xml), 0o600); err != nil {
		t.Fatal(err)
	}
	rep := &AppReport{AsarHdrSHA256: strings.Repeat("a", 64)}
	checkMacOSInfoPlistIntegrity(rep, []string{plist})
	if len(rep.Findings) != 1 || rep.Findings[0].Severity != "HIGH" || !strings.Contains(rep.Findings[0].Title, "default_app.asar") && !strings.Contains(rep.Findings[0].Title, "Resources/app.asar") {
		t.Fatalf("expected HIGH missing Resources/app.asar finding (not CRITICAL mismatch), got %+v", rep.Findings)
	}
}

func TestHasUnsafeContextBridgeExpose_NestedArrowFunction(t *testing.T) {
	nested := []byte(`contextBridge.exposeInMainWorld('api', { send: (ch, data) => ipcRenderer.send(ch, data) });`)
	rep := &AppReport{Target: "preload.js", Findings: []Finding{}}
	AuditSourceBytes(rep, "preload.js", nested)
	found := false
	for _, f := range rep.Findings {
		if f.RuleID == "ASAR-006" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected ASAR-006 on nested arrow function inside exposeInMainWorld, got %+v", rep.Findings)
	}

	safe := []byte(`contextBridge.exposeInMainWorld('api', { ping: (x) => String(x) }); const other = require('fs');`)
	repSafe := &AppReport{Target: "safe.js", Findings: []Finding{}}
	AuditSourceBytes(repSafe, "safe.js", safe)
	for _, f := range repSafe.Findings {
		if f.RuleID == "ASAR-006" {
			t.Fatalf("unexpected ASAR-006 on unrelated require() outside exposeInMainWorld: %+v", f)
		}
	}
}
