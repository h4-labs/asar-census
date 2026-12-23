package report

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/h4-labs/asar-census/internal/audit"
)

// FormatMarkdown renders a single AppReport as concise Markdown.
func FormatMarkdown(rep *audit.AppReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# asar-census Report\n\n")
	fmt.Fprintf(&b, "- **Target:** `%s`\n", rep.Target)
	if rep.Fuses != nil {
		if rep.Fuses.ElectronVersion != "" {
			fmt.Fprintf(&b, "- **Electron Version:** `%s`\n", rep.Fuses.ElectronVersion)
		}
		fmt.Fprintf(&b, "- **Fuse Wire Found:** `%t`\n", rep.Fuses.Found)
	}
	if rep.AsarPath != "" {
		fmt.Fprintf(&b, "- **ASAR Files:** %d (unpacked: %d)\n", rep.AsarFiles, rep.UnpackedFiles)
	}
	fmt.Fprintf(&b, "- **Findings:** %d (critical=%d, high=%d, medium=%d, low=%d)\n\n",
		len(rep.Findings), rep.CriticalCount, rep.HighCount, rep.MediumCount, rep.LowCount)

	if len(rep.Findings) == 0 {
		b.WriteString("No findings.\n")
		return b.String()
	}
	b.WriteString("| Severity | Rule | Location | Summary |\n| --- | --- | --- | --- |\n")
	for _, f := range rep.Findings {
		loc := f.Location
		if loc == "" {
			loc = f.Target
		}
		fmt.Fprintf(&b, "| %s | `%s` | `%s` | %s |\n", f.Severity, f.RuleID, loc, f.Title)
	}
	return b.String()
}

// ToSARIF encodes an AppReport as SARIF 2.1.0 JSON for GitHub Code Scanning.
func ToSARIF(rep *audit.AppReport, version string) ([]byte, error) {
	type text struct {
		Text string `json:"text"`
	}
	type result struct {
		RuleID              string            `json:"ruleId"`
		Level               string            `json:"level"`
		Message             text              `json:"message"`
		PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
		Locations           []struct {
			PhysicalLocation struct {
				ArtifactLocation struct {
					URI string `json:"uri"`
				} `json:"artifactLocation"`
			} `json:"physicalLocation"`
		} `json:"locations"`
	}
	results := make([]result, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		lvl := "note"
		switch strings.ToUpper(f.Severity) {
		case "CRITICAL", "HIGH":
			lvl = "error"
		case "MEDIUM":
			lvl = "warning"
		}
		loc := f.Location
		if loc == "" {
			loc = f.Target
		}
		var r result
		r.RuleID = f.RuleID
		r.Level = lvl
		r.Message = text{Text: f.Title + ": " + f.Detail}
		if f.Fingerprint != "" {
			r.PartialFingerprints = map[string]string{"secretSha256Prefix": f.Fingerprint}
		}
		r.Locations = make([]struct {
			PhysicalLocation struct {
				ArtifactLocation struct {
					URI string `json:"uri"`
				} `json:"artifactLocation"`
			} `json:"physicalLocation"`
		}, 1)
		r.Locations[0].PhysicalLocation.ArtifactLocation.URI = strings.ReplaceAll(loc, `\`, `/`)
		results = append(results, r)
	}
	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{
			{
				"tool": map[string]any{
					"driver": map[string]any{
						"name":           "asar-census",
						"version":        version,
						"informationUri": "https://github.com/h4-labs/asar-census",
					},
				},
				"results": results,
			},
		},
	}
	return json.MarshalIndent(doc, "", "  ")
}

// FormatCensusMarkdown renders a comparative table across multiple Electron app reports.
func FormatCensusMarkdown(reports []*audit.AppReport) string {
	var b strings.Builder
	b.WriteString("# asar-census Fleet Summary\n\n")
	fmt.Fprintf(&b, "- **Targets Audited:** %d\n\n", len(reports))
	b.WriteString("| Target | Electron | RunAsNode | AsarIntegrity | OnlyLoadAsar | C | H | M | L |\n")
	b.WriteString("| --- | --- | --- | --- | --- | ---: | ---: | ---: | ---: |\n")
	for _, r := range reports {
		ver, run, ai, only := "-", "-", "-", "-"
		if r.Fuses != nil {
			if r.Fuses.ElectronVersion != "" {
				ver = r.Fuses.ElectronVersion
			}
			if r.Fuses.Found {
				run = string(r.Fuses.ByName["RunAsNode"])
				ai = string(r.Fuses.ByName["EnableEmbeddedAsarIntegrityValidation"])
				only = string(r.Fuses.ByName["OnlyLoadAppFromAsar"])
			}
		}
		fmt.Fprintf(&b, "| `%s` | %s | %s | %s | %s | %d | %d | %d | %d |\n",
			r.Target, ver, run, ai, only, r.CriticalCount, r.HighCount, r.MediumCount, r.LowCount)
	}
	return b.String()
}
