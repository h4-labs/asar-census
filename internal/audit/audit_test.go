package audit

import (
	"encoding/json"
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
	canary := "ghp_" + strings.Repeat("Z", 32)
	raw, err := asar.Build(map[string][]byte{
		"main.js": []byte(`
			const win = new BrowserWindow({ webPreferences: { nodeIntegration: true, contextIsolation: false, sandbox: false, webSecurity: false } });
			shell.openExternal(userInput);
			const tok = "` + canary + `";
		`),
		"preload.js": []byte(`contextBridge.exposeInMainWorld('api', { ipcRenderer });`),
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
