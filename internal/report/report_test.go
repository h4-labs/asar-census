package report

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/h4-labs/asar-census/internal/audit"
	"github.com/h4-labs/asar-census/internal/fuses"
)

func TestFormatMarkdownSARIFAndCensus(t *testing.T) {
	rep := &audit.AppReport{
		Target:        "AcmeApp",
		AsarPath:      "AcmeApp/resources/app.asar",
		AsarFiles:     12,
		UnpackedFiles: 2,
		CriticalCount: 1,
		HighCount:     1,
		Fuses: &fuses.FuseReport{
			BinaryPath:      "AcmeApp/AcmeApp.exe",
			Found:           true,
			ElectronVersion: "39.4.1",
			ByName: map[string]fuses.FuseState{
				"RunAsNode":                             fuses.StateEnable,
				"EnableEmbeddedAsarIntegrityValidation": fuses.StateEnable,
				"OnlyLoadAppFromAsar":                   fuses.StateDisable,
			},
		},
		Findings: []audit.Finding{
			{RuleID: "FUSE-004", Severity: "CRITICAL", Target: "AcmeApp/AcmeApp.exe", Title: "ASAR Integrity Bypass", Detail: "OnlyLoadAppFromAsar disabled"},
			{RuleID: "ASAR-005", Severity: "HIGH", Target: "AcmeApp", Location: "src/main.js", Title: "Unvalidated shell.openExternal", Detail: "no scheme check"},
		},
	}

	md := FormatMarkdown(rep)
	if !strings.Contains(md, "39.4.1") || !strings.Contains(md, "FUSE-004") || !strings.Contains(md, "src/main.js") {
		t.Fatalf("unexpected markdown:\n%s", md)
	}

	sarifBytes, err := ToSARIF(rep, "0.1.0")
	if err != nil {
		t.Fatalf("ToSARIF: %v", err)
	}
	var parsed struct {
		Version string `json:"version"`
		Runs    []struct {
			Results []struct {
				RuleID string `json:"ruleId"`
				Level  string `json:"level"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(sarifBytes, &parsed); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if parsed.Version != "2.1.0" || len(parsed.Runs) != 1 || len(parsed.Runs[0].Results) != 2 {
		t.Fatalf("unexpected SARIF payload: %+v", parsed)
	}

	census := FormatCensusMarkdown([]*audit.AppReport{rep})
	if !strings.Contains(census, "AcmeApp") || !strings.Contains(census, "ENABLED") || !strings.Contains(census, "DISABLED") {
		t.Fatalf("unexpected census markdown:\n%s", census)
	}

	clean := &audit.AppReport{Target: "CleanApp"}
	if !strings.Contains(FormatMarkdown(clean), "No findings.") {
		t.Fatal("expected clean report to say 'No findings.'")
	}
}
