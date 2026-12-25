package audit

import (
	"testing"
)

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
