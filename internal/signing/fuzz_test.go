package signing

import "testing"

func FuzzInspectBytes(f *testing.F) {
	f.Add(buildTestMachO(csRuntime, "<plist><dict><key>com.apple.security.cs.debugger</key><true/></dict></plist>", "TEAM123456", mhExecute))
	f.Add([]byte("MZ\x00\x00"))
	f.Add([]byte{0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 1})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		_ = InspectBytes(data)
	})
}
