package fuses

import (
	"os"
	"path/filepath"
	"testing"
)

func buildSyntheticElectronBinary(fuseFlags string, version string) []byte {
	var b []byte
	b = append(b, make([]byte, 200)...)
	b = append(b, Sentinel...)
	b = append(b, 1, byte(len(fuseFlags)))
	b = append(b, []byte(fuseFlags)...)
	b = append(b, make([]byte, 100)...)
	if version != "" {
		b = append(b, []byte("Mozilla/5.0 Electron/"+version+" Safari/537.36")...)
	}
	return b
}

func TestScanBytesAndFile(t *testing.T) {
	// RunAsNode=1, CookieEnc=0, NodeOpts=1, Inspect=0, AsarIntegrity=1, OnlyLoadAsar=0, V8Snap=0, FileProto=1, Wasm=1
	raw := buildSyntheticElectronBinary("101010011", "39.4.1")
	rep := ScanBytes("app.exe", raw)
	if !rep.Found {
		t.Fatal("expected fuse wire to be found")
	}
	if rep.WireVersion != 1 || rep.WireLength != 9 {
		t.Fatalf("unexpected wire header: v=%d len=%d", rep.WireVersion, rep.WireLength)
	}
	if rep.ByName["RunAsNode"] != StateEnable || rep.ByName["OnlyLoadAppFromAsar"] != StateDisable || rep.ByName["EnableEmbeddedAsarIntegrityValidation"] != StateEnable {
		t.Fatalf("unexpected decoded fuses: %+v", rep.ByName)
	}
	if rep.ElectronVersion != "39.4.1" {
		t.Fatalf("expected Electron 39.4.1, got %q", rep.ElectronVersion)
	}

	p := filepath.Join(t.TempDir(), "app.exe")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	frep, err := ScanFile(p)
	if err != nil || !frep.Found || frep.ElectronVersion != "39.4.1" || frep.Offset != 200 {
		t.Fatalf("ScanFile mismatch: %+v err=%v", frep, err)
	}
}

func TestScanFileChunkBoundary(t *testing.T) {
	// Place sentinel straddling the 4 MiB chunk boundary to verify overlap handling.
	const chunkSize = 4 << 20
	pad := make([]byte, chunkSize-10)
	var b []byte
	b = append(b, pad...)
	b = append(b, Sentinel...)
	b = append(b, 1, 9)
	b = append(b, []byte("010011001")...)
	b = append(b, []byte(" Electron/41.2.1 ")...)

	p := filepath.Join(t.TempDir(), "boundary.bin")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := ScanFile(p)
	if err != nil || !rep.Found || rep.ElectronVersion != "41.2.1" {
		t.Fatalf("boundary ScanFile failed: %+v err=%v", rep, err)
	}
	if rep.ByName["RunAsNode"] != StateDisable || rep.ByName["OnlyLoadAppFromAsar"] != StateEnable {
		t.Fatalf("unexpected fuses across boundary: %+v", rep.ByName)
	}
}

func TestIsVulnerableToCVE202670597(t *testing.T) {
	cases := []struct {
		ver  string
		want bool
	}{
		{"38.9.9", true},
		{"39.8.7", true},
		{"39.8.8", false},
		{"40.8.9", true},
		{"40.9.0", false},
		{"41.2.0", true},
		{"41.2.1", false},
		{"42.0.0", false},
		{"invalid", false},
	}
	for _, tc := range cases {
		if got := IsVulnerableToCVE202670597(tc.ver); got != tc.want {
			t.Errorf("IsVulnerableToCVE202670597(%q) = %v, want %v", tc.ver, got, tc.want)
		}
	}
}

func TestScanSkipsDecoySentinelAndCapturesMachOSlices(t *testing.T) {
	var b []byte
	// Decoy sentinel with invalid wire version (99) must be skipped.
	b = append(b, Sentinel...)
	b = append(b, 99, 9)
	b = append(b, []byte("000000000")...)
	b = append(b, make([]byte, 128)...)
	// Slice 1 (e.g. arm64) valid wire.
	b = append(b, Sentinel...)
	b = append(b, 1, 9)
	b = append(b, []byte("010011001")...)
	b = append(b, make([]byte, 256)...)
	// Slice 2 (e.g. amd64) valid wire.
	b = append(b, Sentinel...)
	b = append(b, 1, 9)
	b = append(b, []byte("101100110")...)
	b = append(b, []byte(" Chrome/130.0.0.0 Electron/40.8.5 ")...)

	rep := ScanBytes("universal", b)
	if !rep.Found || rep.ByName["RunAsNode"] != StateDisable {
		t.Fatalf("expected decoy skipped and slice 1 decoded, got %+v", rep)
	}
	if len(rep.Slices) != 1 || rep.Slices[0].ByName["RunAsNode"] != StateEnable {
		t.Fatalf("expected second universal slice captured, got %+v", rep.Slices)
	}
	if !rep.VersionFromUA || rep.ElectronVersion != "40.8.5" {
		t.Fatalf("expected UA-backed Electron 40.8.5, got ver=%q fromUA=%v", rep.ElectronVersion, rep.VersionFromUA)
	}

	nonUA := ScanBytes("doc.bin", []byte("Electron/1.2.3"))
	if nonUA.VersionFromUA || nonUA.ElectronVersion != "1.2.3" {
		t.Fatalf("expected non-UA flag for standalone Electron/1.2.3, got %+v", nonUA)
	}
}

func FuzzScanBytes(f *testing.F) {
	f.Add(buildSyntheticElectronBinary("101010011", "39.4.1"))
	f.Add(append(append([]byte{}, Sentinel...), 1, 9, '0', '1', '0', '1'))
	f.Add(append(append([]byte{}, Sentinel...), 1, 255))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		_ = ScanBytes("fuzz.bin", data)
	})
}
