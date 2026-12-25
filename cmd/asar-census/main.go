package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/h4-labs/asar-census/internal/asar"
	"github.com/h4-labs/asar-census/internal/audit"
	"github.com/h4-labs/asar-census/internal/fuses"
	"github.com/h4-labs/asar-census/internal/report"
)

var version = "0.3.0"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	switch args[0] {
	case "scan":
		return runScan(args[1:], stdout, stderr)
	case "badge":
		return runBadge(args[1:], stdout, stderr)
	case "census":
		return runCensus(args[1:], stdout, stderr)
	case "demo":
		return runDemo(stdout)
	case "version", "-v", "--version":
		fmt.Fprintf(stdout, "asar-census %s\n", version)
		return 0
	case "help", "-h", "--help":
		usage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "asar-census: unknown subcommand %q\n", args[0])
		usage(stderr)
		return 2
	}
}

func usage(w io.Writer) {
	fmt.Fprintln(w, `asar-census — Zero-dependency pure-Go Electron fuse wire & ASAR security auditor

Usage:
  asar-census scan [flags] <target>     Audit an Electron binary, app.asar, or installation directory
  asar-census badge [flags] <target>    Emit an SVG Electron fuse hardening grade shield (A+ to F)
  asar-census census [flags] <root>     Audit every immediate subdirectory under <root> into a fleet matrix
  asar-census demo                      Run an offline synthetic Electron binary + app.asar demo
  asar-census version                   Print version`)
}

func runBadge(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("badge", flag.ContinueOnError)
	fs.SetOutput(stderr)
	label := fs.String("label", "electron fuses", "Left-side badge label")
	outPath := fs.String("out", "", "Write SVG badge to file instead of stdout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "asar-census badge requires exactly one target path")
		return 2
	}
	rep, err := audit.ScanTarget(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "asar-census badge: %v\n", err)
		return 1
	}
	grade, color, reason := fuses.Grade(rep.Fuses)
	svg := fuses.RenderBadgeSVG(*label, grade, color, fmt.Sprintf("%s: %s (%s)", *label, grade, reason))
	if *outPath != "" {
		if err := os.WriteFile(*outPath, []byte(svg), 0o644); err != nil {
			fmt.Fprintf(stderr, "asar-census badge: write %s: %v\n", *outPath, err)
			return 1
		}
		return 0
	}
	_, _ = io.WriteString(stdout, svg)
	return 0
}

func runScan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "markdown", "Output format: markdown, json, sarif, badge, or fix")
	outPath := fs.String("out", "", "Write report to file instead of stdout")
	failOn := fs.String("fail-on", "high", "Exit 1 on findings at or above: critical, high, medium, low, none")
	allowFuse := fs.String("allow-fuse", "", "Comma-separated fuse names to keep unchanged in --format fix (e.g. RunAsNode)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "asar-census scan requires exactly one target path")
		return 2
	}
	rep, err := audit.ScanTarget(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "asar-census scan: %v\n", err)
		return 1
	}
	var out []byte
	switch strings.ToLower(*format) {
	case "json":
		out, err = json.MarshalIndent(rep, "", "  ")
		if err == nil {
			out = append(out, '\n')
		}
	case "sarif":
		out, err = report.ToSARIF(rep, version)
		if err == nil {
			out = append(out, '\n')
		}
	case "badge":
		grade, color, reason := fuses.Grade(rep.Fuses)
		out = []byte(fuses.RenderBadgeSVG("electron fuses", grade, color, fmt.Sprintf("electron fuses: %s (%s)", grade, reason)))
	case "fix":
		out = []byte(report.FormatFix(rep, strings.Split(*allowFuse, ",")))
	case "markdown", "md", "text":
		out = []byte(report.FormatMarkdown(rep))
	default:
		fmt.Fprintf(stderr, "asar-census scan: invalid --format %q\n", *format)
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "asar-census scan: render: %v\n", err)
		return 1
	}
	if *outPath != "" {
		if err := os.WriteFile(*outPath, out, 0o644); err != nil {
			fmt.Fprintf(stderr, "asar-census scan: write %s: %v\n", *outPath, err)
			return 1
		}
	} else {
		_, _ = stdout.Write(out)
	}
	if err := validateFailOn(*failOn); err != nil {
		fmt.Fprintf(stderr, "asar-census scan: %v\n", err)
		return 2
	}
	if shouldFail(rep, *failOn) {
		return 1
	}
	return 0
}

func runCensus(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("census", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "markdown", "Output format: markdown or json")
	outPath := fs.String("out", "", "Write report to file instead of stdout")
	failOn := fs.String("fail-on", "none", "Exit 1 if any target has findings at or above: critical, high, medium, low, none")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "asar-census census requires a root directory")
		return 2
	}
	entries, err := os.ReadDir(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "asar-census census: %v\n", err)
		return 1
	}
	var reports []*audit.AppReport
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		target := filepath.Join(fs.Arg(0), e.Name())
		rep, err := audit.ScanTarget(target)
		if err != nil {
			fmt.Fprintf(stderr, "asar-census census: skip %s: %v\n", target, err)
			continue
		}
		if (rep.Fuses != nil && (rep.Fuses.Found || rep.Fuses.ElectronVersion != "")) || rep.AsarPath != "" {
			reports = append(reports, rep)
		}
	}
	var out []byte
	switch strings.ToLower(*format) {
	case "json":
		out, err = json.MarshalIndent(reports, "", "  ")
		if err == nil {
			out = append(out, '\n')
		}
	case "markdown", "md", "text":
		out = []byte(report.FormatCensusMarkdown(reports))
	default:
		fmt.Fprintf(stderr, "asar-census census: invalid --format %q\n", *format)
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "asar-census census: render: %v\n", err)
		return 1
	}
	if *outPath != "" {
		if err := os.WriteFile(*outPath, out, 0o644); err != nil {
			fmt.Fprintf(stderr, "asar-census census: write %s: %v\n", *outPath, err)
			return 1
		}
	} else {
		_, _ = stdout.Write(out)
	}
	for _, r := range reports {
		if shouldFail(r, *failOn) {
			return 1
		}
	}
	return 0
}

func runDemo(stdout io.Writer) int {
	var bin []byte
	bin = append(bin, make([]byte, 64)...)
	bin = append(bin, fuses.Sentinel...)
	bin = append(bin, 1, 9)
	bin = append(bin, []byte("101110011")...)
	bin = append(bin, []byte(" Electron/39.4.1 ")...)

	rawAsar, _ := asar.Build(map[string][]byte{
		"package.json": []byte(`{"name":"synthetic-electron-app","main":"main.js"}`),
		"main.js":      []byte(`new BrowserWindow({ webPreferences: { nodeIntegration: true, contextIsolation: false } }); shell.openExternal(url);`),
		"preload.js":   []byte(`contextBridge.exposeInMainWorld("ipc", { ipcRenderer });`),
	})
	a, _ := asar.OpenBytes("synthetic/resources/app.asar", rawAsar)
	rep := &audit.AppReport{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Target:      "synthetic-electron-app",
		BinaryPath:  "synthetic/app.exe",
		Findings:    []audit.Finding{},
	}
	audit.EvaluateFuses(rep, fuses.ScanBytes("synthetic/app.exe", bin))
	audit.AuditAsar(rep, a)
	_, _ = io.WriteString(stdout, report.FormatMarkdown(rep))
	return 0
}

func validateFailOn(threshold string) error {
	switch strings.ToLower(strings.TrimSpace(threshold)) {
	case "none", "", "critical", "high", "medium", "low":
		return nil
	default:
		return fmt.Errorf("invalid --fail-on %q (expected critical, high, medium, low, or none)", threshold)
	}
}

func shouldFail(rep *audit.AppReport, threshold string) bool {
	switch strings.ToLower(strings.TrimSpace(threshold)) {
	case "none", "":
		return false
	case "critical":
		return rep.CriticalCount > 0
	case "high":
		return rep.CriticalCount > 0 || rep.HighCount > 0
	case "medium":
		return rep.CriticalCount > 0 || rep.HighCount > 0 || rep.MediumCount > 0
	case "low":
		return len(rep.Findings) > 0
	default:
		return false
	}
}
