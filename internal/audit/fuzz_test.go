package audit

import (
	"testing"
)

func FuzzAuditSourceBytes(f *testing.F) {
	f.Add("main.js", []byte(`new BrowserWindow({webPreferences:{nodeIntegration:true,contextIsolation:false}})`))
	f.Add("preload.js", []byte(`contextBridge.exposeInMainWorld('api', { send: (c) => ipcRenderer.send(c) })`))
	f.Add("package.json", []byte(`{"name":"x","main":"../../evil.js"}`))
	f.Add("app.js", []byte(`shell.openExternal(userInput)`))
	f.Fuzz(func(t *testing.T, loc string, content []byte) {
		if len(content) > 256*1024 {
			return
		}
		rep := &AppReport{Target: "fuzz", Findings: []Finding{}}
		AuditSourceBytes(rep, loc, content)
	})
}
