package fuses

import "testing"

func TestDetectElectronVersionPrefersUAAndSkipsZeroMajor(t *testing.T) {
	buf := []byte("doc example Electron/0.0.0 and Electron/1.2.3 before Mozilla/5.0 Chrome/134.0.6998.44 Electron/39.8.8 Safari/537.36")
	rep := ScanBytes("app.bin", buf)
	if rep.ElectronVersion != "39.8.8" {
		t.Fatalf("expected UA version 39.8.8, got %q", rep.ElectronVersion)
	}
	if IsVulnerableToCVE202670597("0.0.0") {
		t.Fatal("expected Electron/0.0.0 to be rejected as invalid")
	}
}
