package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/h4-labs/asar-census/internal/asar"
	"github.com/h4-labs/asar-census/internal/fuses"
	"github.com/h4-labs/asar-census/internal/signing"
)

// Finding describes a single deterministic Electron fuse or ASAR security issue.
type Finding struct {
	RuleID      string `json:"ruleId"`
	CWE         string `json:"cwe,omitempty"`
	Severity    string `json:"severity"` // CRITICAL | HIGH | MEDIUM | LOW
	Target      string `json:"target"`
	Location    string `json:"location,omitempty"`
	Title       string `json:"title"`
	Detail      string `json:"detail"`
	Remediation string `json:"remediation,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
}

// AppReport aggregates fuse wire state, ASAR inventory, and findings for one Electron install.
type AppReport struct {
	GeneratedAt   string            `json:"generatedAt"`
	Target        string            `json:"target"`
	BinaryPath    string            `json:"binaryPath,omitempty"`
	AsarPath      string            `json:"asarPath,omitempty"`
	AsarHdrSHA256 string            `json:"asarHeaderSha256,omitempty"`
	Fuses         *fuses.FuseReport `json:"fuses,omitempty"`
	Signing       *signing.Report   `json:"signing,omitempty"`
	AsarFiles     int               `json:"asarFiles"`
	UnpackedFiles int               `json:"unpackedFiles"`
	Findings      []Finding         `json:"findings"`
	CriticalCount int               `json:"criticalCount"`
	HighCount     int               `json:"highCount"`
	MediumCount   int               `json:"mediumCount"`
	LowCount      int               `json:"lowCount"`
}

func (r *AppReport) add(f Finding) {
	r.Findings = append(r.Findings, f)
	switch strings.ToUpper(f.Severity) {
	case "CRITICAL":
		r.CriticalCount++
	case "HIGH":
		r.HighCount++
	case "MEDIUM":
		r.MediumCount++
	default:
		r.LowCount++
	}
}

var (
	reNodeIntegration = regexp.MustCompile(`(?i)\bnodeIntegration(?:InWorker|InSubFrames)?\s*:\s*true\b`)
	reContextIsoFalse = regexp.MustCompile(`(?i)\bcontextIsolation\s*:\s*false\b`)
	reSandboxFalse    = regexp.MustCompile(`(?i)\bsandbox\s*:\s*false\b`)
	reWebSecFalse     = regexp.MustCompile(`(?i)\b(?:webSecurity\s*:\s*false|allowRunningInsecureContent\s*:\s*true)\b`)
	reOpenExternal    = regexp.MustCompile(`shell\.openExternal\s*\(`)
	reExposeStart     = regexp.MustCompile(`contextBridge\.exposeInMainWorld\s*\(`)
	reUnsafeExposeTok = regexp.MustCompile(`\b(?:ipcRenderer|child_process|require)\b`)
	reSecrets         = []*regexp.Regexp{
		regexp.MustCompile(`sk-[A-Za-z0-9_\-]{20,}`),
		regexp.MustCompile(`ghp_[A-Za-z0-9]{20,}`),
		regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
		regexp.MustCompile(`AIza[0-9A-Za-z_\-]{35}`),
		regexp.MustCompile(`xox[baprs]-[0-9A-Za-z\-]{16,}`),
	}
)

// EvaluateFuses converts decoded Electron fuse state and version into deterministic findings.
func EvaluateFuses(rep *AppReport, fr fuses.FuseReport) {
	rep.Fuses = &fr
	if fr.ElectronVersion != "" && fuses.IsVulnerableToCVE202670597(fr.ElectronVersion) {
		sev := "HIGH"
		title := "Outdated Electron Runtime (< 39.8.8 / 40.9.0 / 41.2.1)"
		detail := "detected Electron/" + fr.ElectronVersion + ", prior to the PID-recycling fuse bypass fixes"
		if !fr.VersionFromUA {
			sev = "LOW"
			title = "Possible Outdated Electron Version (Low Confidence)"
			detail = "matched standalone Electron/" + fr.ElectronVersion + " outside Chrome User-Agent string; verify runtime version manually"
		}
		rep.add(Finding{
			RuleID:      "FUSE-CVE-2026-70597",
			CWE:         "CWE-362",
			Severity:    sev,
			Target:      fr.BinaryPath,
			Title:       title,
			Detail:      detail,
			Remediation: "Upgrade Electron to >= 39.8.8, >= 40.9.0, or >= 41.2.1.",
		})
	}
	if !fr.Found {
		return
	}
	get := func(name string) fuses.FuseState { return fr.ByName[name] }

	if get("RunAsNode") == fuses.StateEnable {
		rep.add(Finding{
			RuleID:      "FUSE-001",
			CWE:         "CWE-250",
			Severity:    "HIGH",
			Target:      fr.BinaryPath,
			Title:       "RunAsNode Fuse Enabled (ELECTRON_RUN_AS_NODE)",
			Detail:      "RunAsNode is ENABLED, allowing arbitrary Node.js execution inheriting OS entitlements/TCC/Keychain access",
			Remediation: "Flip FuseV1Options.RunAsNode to false at build time.",
		})
	}
	if get("EnableNodeOptionsEnvironmentVariable") == fuses.StateEnable {
		rep.add(Finding{
			RuleID:      "FUSE-002",
			CWE:         "CWE-426",
			Severity:    "HIGH",
			Target:      fr.BinaryPath,
			Title:       "EnableNodeOptionsEnvironmentVariable Fuse Enabled",
			Detail:      "NODE_OPTIONS injection is permitted during process startup",
			Remediation: "Flip FuseV1Options.EnableNodeOptionsEnvironmentVariable to false.",
		})
	}
	if get("EnableNodeCliInspectArguments") == fuses.StateEnable {
		rep.add(Finding{
			RuleID:      "FUSE-003",
			CWE:         "CWE-489",
			Severity:    "HIGH",
			Target:      fr.BinaryPath,
			Title:       "EnableNodeCliInspectArguments Fuse Enabled",
			Detail:      "--inspect / --inspect-brk debugging flags remain enabled in the packaged binary",
			Remediation: "Flip FuseV1Options.EnableNodeCliInspectArguments to false.",
		})
	}
	if get("EnableEmbeddedAsarIntegrityValidation") == fuses.StateEnable && get("OnlyLoadAppFromAsar") != fuses.StateEnable {
		rep.add(Finding{
			RuleID:      "FUSE-004",
			CWE:         "CWE-345",
			Severity:    "CRITICAL",
			Target:      fr.BinaryPath,
			Title:       "ASAR Integrity Bypass (OnlyLoadAppFromAsar Disabled)",
			Detail:      "EnableEmbeddedAsarIntegrityValidation is ENABLED while OnlyLoadAppFromAsar is NOT enabled, allowing an unpacked app/ directory to bypass integrity checks",
			Remediation: "Enable FuseV1Options.OnlyLoadAppFromAsar alongside EnableEmbeddedAsarIntegrityValidation.",
		})
	}
	if get("EnableCookieEncryption") == fuses.StateDisable {
		rep.add(Finding{
			RuleID:      "FUSE-005",
			CWE:         "CWE-312",
			Severity:    "MEDIUM",
			Target:      fr.BinaryPath,
			Title:       "Cookie Encryption Fuse Disabled",
			Detail:      "EnableCookieEncryption is DISABLED; session cookies are not OS-keystore encrypted at rest",
			Remediation: "Flip FuseV1Options.EnableCookieEncryption to true.",
		})
	}
	if get("GrantFileProtocolExtraPrivileges") == fuses.StateEnable {
		rep.add(Finding{
			RuleID:      "FUSE-006",
			CWE:         "CWE-732",
			Severity:    "MEDIUM",
			Target:      fr.BinaryPath,
			Title:       "GrantFileProtocolExtraPrivileges Fuse Enabled",
			Detail:      "file:// pages receive elevated cross-origin/filesystem privileges",
			Remediation: "Flip FuseV1Options.GrantFileProtocolExtraPrivileges to false unless strictly required.",
		})
	}
	if get("EnableEmbeddedAsarIntegrityValidation") == fuses.StateDisable {
		rep.add(Finding{
			RuleID:      "FUSE-007",
			CWE:         "CWE-345",
			Severity:    "LOW",
			Target:      fr.BinaryPath,
			Title:       "Embedded ASAR Integrity Validation Disabled",
			Detail:      "packaged app.asar can be modified on disk without signature/hash rejection at launch",
			Remediation: "Enable EnableEmbeddedAsarIntegrityValidation and OnlyLoadAppFromAsar.",
		})
	}
}

// AuditSourceBytes runs deterministic static security checks over a single JS/TS/JSON file
// without ever leaking raw matched secrets into finding details.
func AuditSourceBytes(rep *AppReport, location string, content []byte) {
	if len(content) == 0 {
		return
	}
	src := string(content)
	if reNodeIntegration.MatchString(src) {
		rep.add(Finding{
			RuleID:      "ASAR-001",
			CWE:         "CWE-94",
			Severity:    "CRITICAL",
			Target:      rep.Target,
			Location:    location,
			Title:       "nodeIntegration Enabled in Renderer",
			Detail:      "renderer process has direct Node.js integration enabled, escalating XSS to OS command execution",
			Remediation: "Set nodeIntegration: false and expose minimal IPC methods via preload + contextBridge.",
		})
	}
	if reContextIsoFalse.MatchString(src) {
		rep.add(Finding{
			RuleID:      "ASAR-002",
			CWE:         "CWE-94",
			Severity:    "CRITICAL",
			Target:      rep.Target,
			Location:    location,
			Title:       "contextIsolation Disabled",
			Detail:      "preload scripts share global JS prototypes with untrusted renderer content",
			Remediation: "Set contextIsolation: true (Electron default).",
		})
	}
	if reSandboxFalse.MatchString(src) {
		rep.add(Finding{
			RuleID:      "ASAR-003",
			CWE:         "CWE-265",
			Severity:    "HIGH",
			Target:      rep.Target,
			Location:    location,
			Title:       "Renderer Sandbox Disabled",
			Detail:      "BrowserWindow explicitly sets sandbox: false",
			Remediation: "Remove sandbox: false or set sandbox: true.",
		})
	}
	if reWebSecFalse.MatchString(src) {
		rep.add(Finding{
			RuleID:      "ASAR-004",
			CWE:         "CWE-346",
			Severity:    "HIGH",
			Target:      rep.Target,
			Location:    location,
			Title:       "Same-Origin Policy or Mixed-Content Protections Disabled",
			Detail:      "webSecurity: false or allowRunningInsecureContent: true weakens renderer origin isolation",
			Remediation: "Keep webSecurity: true and allowRunningInsecureContent: false.",
		})
	}
	if reOpenExternal.MatchString(src) && hasUnvalidatedOpenExternal(src) {
		rep.add(Finding{
			RuleID:      "ASAR-005",
			CWE:         "CWE-78",
			Severity:    "HIGH",
			Target:      rep.Target,
			Location:    location,
			Title:       "Unvalidated shell.openExternal Call",
			Detail:      "shell.openExternal() appears without an apparent https:/protocol allowlist check near the call site",
			Remediation: "Parse with new URL() and allow only https: (or vetted http:) before calling shell.openExternal().",
		})
	}
	if hasUnsafeContextBridgeExpose(src) {
		rep.add(Finding{
			RuleID:      "ASAR-006",
			CWE:         "CWE-749",
			Severity:    "MEDIUM",
			Target:      rep.Target,
			Location:    location,
			Title:       "Overbroad contextBridge Exposure",
			Detail:      "contextBridge.exposeInMainWorld references raw ipcRenderer, child_process, or require",
			Remediation: "Expose narrow, validated per-action wrappers instead of raw IPC/Node primitives.",
		})
	}
	for _, re := range reSecrets {
		if m := re.FindString(src); m != "" {
			if isPlaceholderOrLowEntropy(m) {
				continue
			}
			prefix := safeSecretPrefix(m)
			sum := sha256.Sum256([]byte(m))
			fp := hex.EncodeToString(sum[:6])
			rep.add(Finding{
				RuleID:      "ASAR-007",
				CWE:         "CWE-798",
				Severity:    "HIGH",
				Target:      rep.Target,
				Location:    location,
				Title:       "Hardcoded Credential Pattern in Packaged App",
				Detail:      "detected hardcoded credential matching prefix " + prefix + "...[REDACTED] (fp:" + fp + ")",
				Remediation: "Remove secrets from client bundles and broker API calls through a backend service.",
				Fingerprint: fp,
			})
		}
	}
	if strings.EqualFold(filepath.Base(location), "package.json") && hasTraversalMain(src) {
		rep.add(Finding{
			RuleID:      "ASAR-010",
			CWE:         "CWE-22",
			Severity:    "HIGH",
			Target:      rep.Target,
			Location:    location,
			Title:       "ASAR package.json main Escapes Archive Root",
			Detail:      "package.json declares a main entrypoint containing parent-directory traversal (..)",
			Remediation: "Set package.json main to a normalized relative path inside app.asar.",
		})
	}
}

func isPlaceholderOrLowEntropy(s string) bool {
	low := strings.ToLower(s)
	for _, p := range []string{"example", "placeholder", "your_api", "your-api", "dummy", "redacted", "changeme", "xxxxxxxx", "00000000", "11111111", "aaaaaaaa", "test_key", "fake_key"} {
		if strings.Contains(low, p) {
			return true
		}
	}
	body := s
	if len(s) > 20 && !strings.HasPrefix(s, "sk-") && !strings.HasPrefix(s, "gh") {
		if idx := strings.IndexAny(s, "_."); idx >= 0 && idx+1 < len(s) && len(s[idx+1:]) >= 12 {
			body = s[idx+1:]
		}
	}
	if len(body) < 12 {
		return true
	}
	var counts [256]int
	uniq := 0
	for i := 0; i < len(body); i++ {
		if counts[body[i]] == 0 {
			uniq++
		}
		counts[body[i]]++
	}
	if uniq <= 4 {
		return true
	}
	n := float64(len(body))
	var ent float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		ent -= p * math.Log2(p)
	}
	return ent < 3.0
}

func hasUnvalidatedOpenExternal(src string) bool {
	const window = 240
	locs := reOpenExternal.FindAllStringIndex(src, -1)
	for _, loc := range locs {
		start := loc[0] - window
		if start < 0 {
			start = 0
		}
		end := loc[1] + window
		if end > len(src) {
			end = len(src)
		}
		ctx := strings.ToLower(src[start:end])
		if !strings.Contains(ctx, "https:") && !strings.Contains(ctx, "protocol") && !strings.Contains(ctx, "new url(") {
			return true
		}
	}
	return false
}

func hasTraversalMain(src string) bool {
	var pkg struct {
		Main string `json:"main"`
	}
	if err := json.Unmarshal([]byte(src), &pkg); err != nil {
		return false
	}
	if pkg.Main == "" {
		return false
	}
	norm := strings.ReplaceAll(pkg.Main, "\\", "/")
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func isScannableFile(p string) bool {
	norm := strings.ReplaceAll(p, "\\", "/")
	if strings.HasPrefix(norm, "node_modules/") || strings.Contains(norm, "/node_modules/") {
		return false
	}
	ext := strings.ToLower(filepath.Ext(norm))
	switch ext {
	case ".js", ".mjs", ".cjs", ".ts", ".json":
		return true
	default:
		return false
	}
}

// AuditAsar audits all first-party JS/TS/JSON entries inside an open Archive.
func AuditAsar(rep *AppReport, a *asar.Archive) {
	rep.AsarPath = a.Path
	rep.AsarHdrSHA256 = a.HeaderHash
	rep.AsarFiles = len(a.Entries)
	rep.UnpackedFiles = a.UnpackedN
	for _, e := range a.Entries {
		if e.Unpacked || !isScannableFile(e.Path) || e.Size == 0 {
			continue
		}
		if e.Size > 2<<20 {
			rep.add(Finding{
				RuleID:   "ASAR-WARN-001",
				Severity: "LOW",
				Target:   rep.Target,
				Location: e.Path,
				Title:    "Large File Skipped (>2 MiB Static Scan Cap)",
				Detail:   "entry exceeds 2 MiB per-file static scan limit; inspect manually for minified handlers or credentials",
			})
			continue
		}
		data, err := a.ReadFile(e, 2<<20)
		if err != nil {
			continue
		}
		AuditSourceBytes(rep, e.Path, data)
	}
}

func hasUnsafeContextBridgeExpose(src string) bool {
	locs := reExposeStart.FindAllStringIndex(src, -1)
	for _, loc := range locs {
		// Walk balanced parentheses (capped at 4 KiB window) so nested arrow functions
		// like exposeInMainWorld('api', { send: (c) => ipcRenderer.send(c) }) are inspected in full.
		start := loc[1] - 1
		end := start + 4096
		if end > len(src) {
			end = len(src)
		}
		depth := 0
		inStr := byte(0)
		escaped := false
		closeIdx := end
		for i := start; i < end; i++ {
			c := src[i]
			if inStr != 0 {
				if escaped {
					escaped = false
				} else if c == '\\' {
					escaped = true
				} else if c == inStr {
					inStr = 0
				}
				continue
			}
			if c == '/' && i+1 < end {
				if src[i+1] == '/' {
					i += 2
					for i < end && src[i] != '\n' {
						i++
					}
					continue
				}
				if src[i+1] == '*' {
					i += 2
					for i+1 < end && !(src[i] == '*' && src[i+1] == '/') {
						i++
					}
					i++
					continue
				}
			}
			if c == '\'' || c == '"' || c == '`' {
				inStr = c
				continue
			}
			if c == '(' {
				depth++
			} else if c == ')' {
				depth--
				if depth == 0 {
					closeIdx = i + 1
					break
				}
			}
		}
		if reUnsafeExposeTok.MatchString(src[start:closeIdx]) {
			return true
		}
	}
	return false
}

// ScanTarget audits a single Electron binary, app.asar file, or installation directory.
func ScanTarget(target string) (*AppReport, error) {
	rep := &AppReport{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Target:      target,
		Findings:    []Finding{},
	}
	st, err := os.Stat(target)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		if strings.EqualFold(filepath.Ext(target), ".asar") {
			a, err := asar.Open(target)
			if err != nil {
				return nil, err
			}
			defer a.Close()
			AuditAsar(rep, a)
			checkSiblingUnpackedAppDir(rep, target)
			return rep, nil
		}
		fr, err := fuses.ScanFile(target)
		if err != nil {
			return nil, err
		}
		rep.BinaryPath = target
		EvaluateFuses(rep, fr)
		if sr, serr := signing.InspectFile(target); serr == nil {
			EvaluateSigning(rep, sr)
		}
		return rep, nil
	}

	// Directory mode: inspect candidate app.asar files and Electron runtime binaries
	// across Linux, Windows (.exe), and macOS (Contents/Frameworks/Electron Framework).
	// Do not require +x mode bits because zip/archive extractors on non-native OSes often strip them.
	type candBin struct {
		path string
		size int64
	}
	var asarPaths []string
	var binCands []candBin
	var macMainExes []string
	var macHelperExes []string
	var plistPaths []string
	_ = filepath.WalkDir(target, func(p string, d os.DirEntry, werr error) error {
		if werr != nil || d.IsDir() || d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		name := strings.ToLower(d.Name())
		slash := strings.ReplaceAll(p, "\\", "/")
		if name == "app.asar" {
			asarPaths = append(asarPaths, p)
			return nil
		}
		if name == "info.plist" && strings.Contains(strings.ToLower(slash), "contents/info.plist") {
			plistPaths = append(plistPaths, p)
			return nil
		}
		if strings.Contains(slash, "/Contents/MacOS/") {
			if strings.Contains(slash, "/Contents/Frameworks/") && strings.Contains(slash, ".app/Contents/MacOS/") {
				macHelperExes = append(macHelperExes, p)
			} else if !strings.Contains(slash, "/Contents/Frameworks/") {
				macMainExes = append(macMainExes, p)
			}
		}
		info, ierr := d.Info()
		if ierr != nil || info.Size() < 1<<20 {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(name))
		skipExt := false
		switch ext {
		case ".asar", ".pak", ".dat", ".so", ".node", ".wasm", ".map", ".js", ".mjs", ".cjs", ".ts", ".json", ".txt", ".html", ".css", ".png", ".jpg", ".jpeg", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".zip", ".gz", ".xz", ".zst", ".plist", ".xml", ".yml", ".yaml", ".md", ".pdf", ".mp4", ".webm", ".db", ".sqlite", ".dll":
			skipExt = true
		case ".bin":
			// Skip small Chromium snapshot blobs (<20 MiB), but scan renamed Electron executables like rocketchat-desktop.bin.
			skipExt = info.Size() < 20<<20
		}
		if name == "electron framework" ||
			strings.HasSuffix(name, ".exe") ||
			strings.Contains(slash, "Contents/MacOS/") ||
			(!skipExt && info.Size() >= 20<<20) ||
			(info.Mode()&0o111 != 0 && !skipExt) {
			binCands = append(binCands, candBin{path: p, size: info.Size()})
		}
		return nil
	})
	// Check largest candidate binaries first (the Electron runtime / Electron Framework is typically >80 MiB).
	sort.Slice(binCands, func(i, j int) bool {
		if binCands[i].size != binCands[j].size {
			return binCands[i].size > binCands[j].size
		}
		return binCands[i].path < binCands[j].path
	})
	var bestFuse *fuses.FuseReport
	var bestBin string
	for _, bc := range binCands {
		if fr, err := fuses.ScanFile(bc.path); err == nil {
			if fr.Found {
				cp := fr
				bestFuse = &cp
				bestBin = bc.path
				break
			}
			if bestFuse == nil && fr.ElectronVersion != "" {
				cp := fr
				bestFuse = &cp
				bestBin = bc.path
			}
		}
	}
	if bestFuse != nil {
		rep.BinaryPath = bestBin
		EvaluateFuses(rep, *bestFuse)
	}
	for _, ap := range asarPaths {
		if a, err := asar.Open(ap); err == nil {
			AuditAsar(rep, a)
			_ = a.Close()
			checkSiblingUnpackedAppDir(rep, ap)
			break
		}
	}
	if rep.Fuses != nil && rep.Fuses.Found && rep.Fuses.ByName["EnableEmbeddedAsarIntegrityValidation"] == fuses.StateEnable {
		checkMacOSInfoPlistIntegrity(rep, plistPaths)
	}
	checkExecutableSigning(rep, macMainExes, macHelperExes)
	return rep, nil
}

// EvaluateSigning records code-signing report metadata and emits deterministic SIGN-* findings.
func EvaluateSigning(rep *AppReport, sr signing.Report) {
	if sr.Format == "unknown" {
		return
	}
	cp := sr
	rep.Signing = &cp
	switch sr.Format {
	case "macho":
		if !sr.Signed {
			rep.add(Finding{
				RuleID:      "SIGN-MAC-001",
				CWE:         "CWE-347",
				Severity:    "HIGH",
				Target:      sr.Path,
				Title:       "macOS Mach-O Executable Is Unsigned",
				Detail:      "top-level Mach-O executable lacks LC_CODE_SIGNATURE",
				Remediation: "Sign all bundle executables with a Developer ID certificate and enable Hardened Runtime.",
			})
			return
		}
		if sr.Adhoc {
			rep.add(Finding{
				RuleID:      "SIGN-MAC-001",
				CWE:         "CWE-347",
				Severity:    "HIGH",
				Target:      sr.Path,
				Title:       "macOS Mach-O Executable Uses Ad-Hoc Signature",
				Detail:      "executable is signed with CS_ADHOC (no Developer ID Team ID binding or notarization)",
				Remediation: "Sign with a Developer ID Application identity and notarize with Apple.",
			})
		}
		if !sr.HardenedRuntime {
			rep.add(Finding{
				RuleID:      "SIGN-MAC-002",
				CWE:         "CWE-693",
				Severity:    "HIGH",
				Target:      sr.Path,
				Title:       "macOS Hardened Runtime Disabled (CS_RUNTIME Off)",
				Detail:      "Mach-O CodeDirectory flags omit CS_RUNTIME (0x10000)",
				Remediation: "Re-sign with `codesign --options runtime`.",
			})
		}
		for _, ent := range sr.InjectionEntitlements {
			sev := "HIGH"
			if ent == "com.apple.security.get-task-allow" || ent == "com.apple.security.cs.debugger" {
				sev = "CRITICAL"
			}
			rep.add(Finding{
				RuleID:      "SIGN-MAC-003",
				CWE:         "CWE-250",
				Severity:    sev,
				Target:      sr.Path,
				Title:       "macOS Code-Injection Entitlement Enabled (" + ent + ")",
				Detail:      "main Mach-O executable declares " + ent + "=true, widening dylib/runtime/TCC injection exposure",
				Remediation: "Remove unnecessary code-signing exception entitlements before shipping production builds.",
			})
		}
	case "pe":
		if !sr.Signed {
			rep.add(Finding{
				RuleID:      "SIGN-WIN-001",
				CWE:         "CWE-347",
				Severity:    "HIGH",
				Target:      sr.Path,
				Title:       "Windows PE Executable Lacks Authenticode Signature",
				Detail:      "PE IMAGE_DIRECTORY_ENTRY_SECURITY contains no WIN_CERT_TYPE_PKCS_SIGNED_DATA signature",
				Remediation: "Authenticode-sign the installed main Electron executable (not only the outer installer) with SHA-256 and RFC 3161 timestamping.",
			})
		}
	}
}

func checkExecutableSigning(rep *AppReport, macMainExes, macHelperExes []string) {
	// Prefer top-level .app/Contents/MacOS/<exe> (outside Contents/Frameworks/) over Electron Framework dylib.
	sort.Strings(macMainExes)
	var mainSig *signing.Report
	for _, p := range macMainExes {
		if sr, err := signing.InspectFile(p); err == nil && sr.Format == "macho" {
			EvaluateSigning(rep, sr)
			cp := sr
			mainSig = &cp
			break
		}
	}
	if mainSig != nil && len(macHelperExes) > 0 {
		evaluateHelperSigning(rep, *mainSig, macHelperExes)
		return
	}
	if mainSig != nil {
		return
	}
	if rep.BinaryPath != "" && strings.HasSuffix(strings.ToLower(rep.BinaryPath), ".exe") {
		if sr, err := signing.InspectFile(rep.BinaryPath); err == nil && sr.Format == "pe" {
			EvaluateSigning(rep, sr)
		}
	}
}

// evaluateHelperSigning flags nested Contents/Frameworks/*.app/Contents/MacOS/*
// executables that carry weaker signing flags or extra code-injection entitlements
// relative to the top-level main bundle executable (SIGN-MAC-004).
func evaluateHelperSigning(rep *AppReport, mainSig signing.Report, helperPaths []string) {
	sort.Strings(helperPaths)
	mainInj := make(map[string]bool, len(mainSig.InjectionEntitlements))
	for _, e := range mainSig.InjectionEntitlements {
		mainInj[e] = true
	}
	for _, hp := range helperPaths {
		sr, err := signing.InspectFile(hp)
		if err != nil || sr.Format != "macho" {
			continue
		}
		if mainSig.Signed && !mainSig.Adhoc && (!sr.Signed || sr.Adhoc) {
			reason := "unsigned"
			if sr.Adhoc {
				reason = "ad-hoc signed"
			}
			rep.add(Finding{
				RuleID:      "SIGN-MAC-004",
				CWE:         "CWE-347",
				Severity:    "HIGH",
				Target:      hp,
				Location:    hp,
				Title:       "macOS Helper Executable Weaker Signature Than Main App",
				Detail:      "nested helper " + filepath.Base(hp) + " is " + reason + " while the main executable carries a non-ad-hoc signature",
				Remediation: "Sign all nested Helper .app bundles with the same Developer ID identity and Hardened Runtime policy as the main app.",
			})
			continue
		}
		if mainSig.HardenedRuntime && !sr.HardenedRuntime {
			rep.add(Finding{
				RuleID:      "SIGN-MAC-004",
				CWE:         "CWE-693",
				Severity:    "HIGH",
				Target:      hp,
				Location:    hp,
				Title:       "macOS Helper Executable Omits Hardened Runtime",
				Detail:      "nested helper " + filepath.Base(hp) + " lacks CS_RUNTIME (0x10000) while the main executable enables Hardened Runtime",
				Remediation: "Enable --options runtime on every nested Helper .app bundle.",
			})
		}
		for _, ent := range sr.InjectionEntitlements {
			if mainInj[ent] {
				continue
			}
			sev := "HIGH"
			if ent == "com.apple.security.get-task-allow" || ent == "com.apple.security.cs.debugger" {
				sev = "CRITICAL"
			}
			rep.add(Finding{
				RuleID:      "SIGN-MAC-004",
				CWE:         "CWE-250",
				Severity:    sev,
				Target:      hp,
				Location:    hp,
				Title:       "macOS Helper Adds Code-Injection Entitlement (" + ent + ")",
				Detail:      "nested helper " + filepath.Base(hp) + " enables " + ent + "=true absent from the main executable",
				Remediation: "Remove unnecessary exception entitlements from nested Helper .app bundles (especially Helper (Plugin).app).",
			})
		}
	}
}

var reHex64 = regexp.MustCompile(`(?i)\b([0-9a-f]{64})\b`)

func checkMacOSInfoPlistIntegrity(rep *AppReport, plistPaths []string) {
	if len(plistPaths) == 0 {
		return
	}
	// Prefer the top-level bundle .app/Contents/Info.plist over nested Helper.app plists inside Contents/Frameworks/.
	sort.Slice(plistPaths, func(i, j int) bool {
		pi := strings.ToLower(strings.ReplaceAll(plistPaths[i], "\\", "/"))
		pj := strings.ToLower(strings.ReplaceAll(plistPaths[j], "\\", "/"))
		fi := strings.Contains(pi, "/contents/frameworks/")
		fj := strings.Contains(pj, "/contents/frameworks/")
		if fi != fj {
			return !fi
		}
		if len(pi) != len(pj) {
			return len(pi) < len(pj)
		}
		return pi < pj
	})
	p := plistPaths[0]
	st, err := os.Lstat(p)
	if err != nil || st.Mode()&os.ModeSymlink != 0 || st.Size() > 1<<20 {
		return
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return
	}
	if bytes.HasPrefix(b, []byte("bplist00")) {
		// Binary plists lack XML <dict> delimiters; defer full bplist decoding rather than emitting heuristic mismatches.
		return
	}
	entries, foundKey := parseElectronAsarIntegrityPlist(b)
	if !foundKey {
		rep.add(Finding{
			RuleID:      "ASAR-009",
			CWE:         "CWE-345",
			Severity:    "HIGH",
			Target:      p,
			Location:    p,
			Title:       "Missing ElectronAsarIntegrity in macOS Info.plist",
			Detail:      "EnableEmbeddedAsarIntegrityValidation is ENABLED but Contents/Info.plist lacks ElectronAsarIntegrity header hash entries",
			Remediation: "Populate ElectronAsarIntegrity in Contents/Info.plist during signing/packaging.",
		})
		return
	}
	if rep.AsarHdrSHA256 == "" {
		return
	}
	appHash, hasApp := entries["Resources/app.asar"]
	if !hasApp {
		if _, hasDef := entries["Resources/default_app.asar"]; hasDef {
			rep.add(Finding{
				RuleID:      "ASAR-009",
				CWE:         "CWE-345",
				Severity:    "HIGH",
				Target:      p,
				Location:    p,
				Title:       "Missing Resources/app.asar Entry in macOS ElectronAsarIntegrity",
				Detail:      "EnableEmbeddedAsarIntegrityValidation is ENABLED, but Info.plist only lists Resources/default_app.asar instead of Resources/app.asar",
				Remediation: "Populate ElectronAsarIntegrity.Resources/app.asar with the packaged app.asar header SHA-256 during signing.",
			})
			return
		}
		rep.add(Finding{
			RuleID:      "ASAR-009",
			CWE:         "CWE-345",
			Severity:    "HIGH",
			Target:      p,
			Location:    p,
			Title:       "Malformed ElectronAsarIntegrity Hash in macOS Info.plist",
			Detail:      "ElectronAsarIntegrity key is present but lacks a Resources/app.asar hash entry",
			Remediation: "Regenerate ElectronAsarIntegrity SHA-256 header hash during packaging.",
		})
		return
	}
	if len(appHash) != 64 || !reHex64.MatchString(appHash) {
		rep.add(Finding{
			RuleID:      "ASAR-009",
			CWE:         "CWE-345",
			Severity:    "HIGH",
			Target:      p,
			Location:    p,
			Title:       "Malformed ElectronAsarIntegrity Hash in macOS Info.plist",
			Detail:      "ElectronAsarIntegrity.Resources/app.asar does not contain a valid 64-hex SHA-256 digest",
			Remediation: "Regenerate ElectronAsarIntegrity SHA-256 header hash during packaging.",
		})
		return
	}
	want := strings.ToLower(rep.AsarHdrSHA256)
	if strings.EqualFold(appHash, want) {
		return
	}
	rep.add(Finding{
		RuleID:      "ASAR-009",
		CWE:         "CWE-345",
		Severity:    "CRITICAL",
		Target:      p,
		Location:    p,
		Title:       "ElectronAsarIntegrity SHA-256 Mismatch in macOS Info.plist",
		Detail:      "app.asar header SHA-256 (" + want[:12] + "...) does not match Info.plist ElectronAsarIntegrity hash (" + strings.ToLower(appHash)[:12] + "...)",
		Remediation: "Rebuild and re-sign the macOS bundle so Info.plist matches the packaged app.asar header hash.",
	})
}

func safeSecretPrefix(m string) string {
	for _, p := range []string{"github_pat_", "sk-ant-", "sk-proj-", "sk-or-v1-", "sk_live_", "rk_live_", "glpat-", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "AKIA", "ASIA", "AIza", "xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-", "sk-", "gsk_", "hf_", "npm_", "pypi-", "SG."} {
		if strings.HasPrefix(m, p) {
			return p
		}
	}
	if len(m) > 3 {
		return m[:3]
	}
	return m
}

func parseElectronAsarIntegrityPlist(data []byte) (map[string]string, bool) {
	entries := map[string]string{}
	dec := xml.NewDecoder(bytes.NewReader(data))
	found := false
	dictDepth := 0
	inIntegrity := false
	integrityDepth := 0
	inResourceKey := ""
	resourceDepth := 0
	var curKey, curStr string
	readingKey := false
	readingStr := false
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "dict":
				dictDepth++
				if dictDepth == 2 && curKey == "ElectronAsarIntegrity" && !inIntegrity {
					found = true
					inIntegrity = true
					integrityDepth = dictDepth
					curKey = ""
				} else if inIntegrity && dictDepth == integrityDepth+1 && curKey != "" {
					inResourceKey = curKey
					resourceDepth = dictDepth
					curKey = ""
				}
			case "key":
				if dictDepth == 1 || (inIntegrity && (dictDepth == integrityDepth || dictDepth == resourceDepth)) {
					readingKey = true
					curKey = ""
				}
			case "string":
				if inIntegrity && inResourceKey != "" && dictDepth == resourceDepth && curKey == "hash" {
					readingStr = true
					curStr = ""
				}
			default:
				if dictDepth == 1 && curKey != "" {
					curKey = ""
				}
			}
		case xml.CharData:
			if readingKey {
				curKey += string(t)
			} else if readingStr {
				curStr += string(t)
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "key":
				readingKey = false
				curKey = strings.TrimSpace(curKey)
			case "string":
				if readingStr {
					readingStr = false
					entries[inResourceKey] = strings.TrimSpace(curStr)
					curKey = ""
				}
			case "dict":
				if inIntegrity && dictDepth == resourceDepth {
					inResourceKey = ""
					resourceDepth = 0
				} else if inIntegrity && dictDepth == integrityDepth {
					inIntegrity = false
					integrityDepth = 0
				}
				if dictDepth > 0 {
					dictDepth--
				}
			}
		}
	}
	return entries, found
}

func checkSiblingUnpackedAppDir(rep *AppReport, asarPath string) {
	appDir := filepath.Join(filepath.Dir(asarPath), "app")
	if st, err := os.Lstat(appDir); err == nil && st.Mode()&os.ModeSymlink == 0 && st.IsDir() {
		rep.add(Finding{
			RuleID:      "ASAR-008",
			CWE:         "CWE-345",
			Severity:    "MEDIUM",
			Target:      appDir,
			Location:    appDir,
			Title:       "Unpacked app/ Directory Alongside app.asar",
			Detail:      "an unpacked app/ directory sits next to app.asar; unless OnlyLoadAppFromAsar is enabled, Electron loads it first",
			Remediation: "Remove stray app/ directories and enforce OnlyLoadAppFromAsar.",
		})
	}
}
