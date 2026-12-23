package audit

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/h4-labs/asar-census/internal/fuses"
)

func makeFakeElectronBinary() []byte {
	buf := make([]byte, (1<<20)+128)
	copy(buf[64:], fuses.Sentinel)
	wireOff := 64 + len(fuses.Sentinel)
	buf[wireOff] = 1   // Wire version 1
	buf[wireOff+1] = 8 // 8 fuse slots
	copy(buf[wireOff+2:], "01001100")
	copy(buf[4096:], "Chrome/134.0.0.0 Electron/45.1.0 Safari/537.36")
	return buf
}

func TestScanTargetFindsMacOSFrameworkAndNonExecutableLinuxBinary(t *testing.T) {
	// 1. macOS Electron Framework inside Contents/Frameworks/
	mac := t.TempDir()
	fwDir := filepath.Join(mac, "Demo.app", "Contents", "Frameworks", "Electron Framework.framework", "Versions", "A")
	if err := os.MkdirAll(fwDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fwDir, "Electron Framework"), makeFakeElectronBinary(), 0644); err != nil {
		t.Fatal(err)
	}
	repMac, err := ScanTarget(mac)
	if err != nil {
		t.Fatal(err)
	}
	if repMac.Fuses == nil || !repMac.Fuses.Found || repMac.Fuses.ElectronVersion != "45.1.0" {
		t.Fatalf("macOS Electron Framework not detected: %+v", repMac.Fuses)
	}

	// 2. Linux binary extracted from zip without +x bit (mode 0644, >=20 MiB)
	lnx := t.TempDir()
	big := make([]byte, 20<<20)
	copy(big, makeFakeElectronBinary())
	if err := os.WriteFile(filepath.Join(lnx, "demo-app"), big, 0644); err != nil {
		t.Fatal(err)
	}
	repLnx, err := ScanTarget(lnx)
	if err != nil {
		t.Fatal(err)
	}
	if repLnx.Fuses == nil || !repLnx.Fuses.Found || repLnx.Fuses.ElectronVersion != "45.1.0" {
		t.Fatalf("non-executable Linux Electron binary not detected: %+v", repLnx.Fuses)
	}

	// 3. Reverse-DNS Linux binary name (e.g., com.Mattermost.Desktop) without +x
	rdns := t.TempDir()
	bigRdns := make([]byte, 20<<20)
	copy(bigRdns, makeFakeElectronBinary())
	if err := os.WriteFile(filepath.Join(rdns, "com.Mattermost.Desktop"), bigRdns, 0644); err != nil {
		t.Fatal(err)
	}
	repRdns, err := ScanTarget(rdns)
	if err != nil {
		t.Fatal(err)
	}
	if repRdns.Fuses == nil || !repRdns.Fuses.Found || repRdns.Fuses.ElectronVersion != "45.1.0" {
		t.Fatalf("reverse-DNS Linux binary not detected: %+v", repRdns.Fuses)
	}
}
