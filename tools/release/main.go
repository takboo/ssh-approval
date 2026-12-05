// Command release builds deterministic cross-platform release archives,
// computes SHA256SUMS, and renders the Homebrew Formula for ssh-approval.
package main

import (
	"archive/tar"
	"bytes"
	"cmp"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

type target struct {
	GOOS   string
	GOARCH string
}

var releaseTargets = []target{
	{GOOS: "darwin", GOARCH: "amd64"},
	{GOOS: "darwin", GOARCH: "arm64"},
	{GOOS: "linux", GOARCH: "amd64"},
	{GOOS: "linux", GOARCH: "arm64"},
}

var (
	reVersion        = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`)
	reStableSemver   = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	reVersionStmt    = regexp.MustCompile(`^[ \t]*version(?:[^A-Za-z0-9_?!]|$)`)
	reFormulaVersion = regexp.MustCompile(`^[ \t]*version[ \t]+"([^"]+)"[ \t]*$`)
	reRepo           = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	reSHA256         = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reSumLine        = regexp.MustCompile(`^([0-9a-f]{64})  ([A-Za-z0-9_.-]+)$`)
)

const binaryName = "ssh-approval"

type options struct {
	version     string
	repo        string
	outDir      string
	sourceDir   string
	goBin       string
	checksums   string
	formulaOut  string
	noDowngrade bool
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	opts, err := parseArgs(args, stderr)
	if err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintf(stderr, "release: %v\n", err)
			return 2
		}
		return 0
	}

	versionNoV, err := validateVersion(opts.version)
	if err != nil {
		fmt.Fprintf(stderr, "release: %v\n", err)
		return 2
	}
	if err := validateRepo(opts.repo); err != nil {
		fmt.Fprintf(stderr, "release: %v\n", err)
		return 2
	}
	if opts.noDowngrade {
		if _, err := parseStableSemver(versionNoV); err != nil {
			fmt.Fprintf(stderr, "release: --no-downgrade requires a stable release version (vMAJOR.MINOR.PATCH): %v\n", err)
			return 2
		}
	}

	if opts.checksums != "" {
		skipped, existingVer, err := runFormulaFromChecksums(opts, versionNoV)
		if err != nil {
			fmt.Fprintf(stderr, "release: %v\n", err)
			return 1
		}
		if skipped {
			fmt.Fprintf(stdout, "skipping formula update: existing version %s is newer than %s\n", existingVer, versionNoV)
			return 0
		}
		fmt.Fprintf(stdout, "rendered formula: %s\n", opts.formulaOut)
		return 0
	}

	if err := runBuildAndPackage(opts, versionNoV); err != nil {
		fmt.Fprintf(stderr, "release: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "packaged %d targets into %s\n", len(releaseTargets), opts.outDir)
	return 0
}

func parseArgs(args []string, stderr io.Writer) (options, error) {
	fs := flag.NewFlagSet("release", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var opts options
	fs.StringVar(&opts.version, "version", "", "release version tag (e.g. v0.1.0 or v0.1.0-rc.1)")
	fs.StringVar(&opts.repo, "repo", "", "GitHub repository in owner/name format")
	fs.StringVar(&opts.outDir, "out-dir", "", "output directory for archives, SHA256SUMS, and Formula")
	fs.StringVar(&opts.sourceDir, "source-dir", ".", "repository source directory (build mode)")
	fs.StringVar(&opts.goBin, "go-bin", "go", "Go compiler binary path (build mode)")
	fs.StringVar(&opts.checksums, "checksums", "", "path to existing SHA256SUMS (formula-only mode)")
	fs.StringVar(&opts.formulaOut, "formula-out", "", "output path for Formula/ssh-approval.rb (formula-only mode)")
	fs.BoolVar(&opts.noDowngrade, "no-downgrade", false, "do not overwrite an existing formula with an older stable version (formula-only mode)")

	if err := fs.Parse(args); err != nil {
		return options{}, err
	}
	if fs.NArg() != 0 {
		return options{}, fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}

	visited := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		visited[f.Name] = true
	})

	if opts.version == "" {
		return options{}, errors.New("--version is required")
	}
	if opts.repo == "" {
		return options{}, errors.New("--repo is required")
	}

	hasBuildMode := visited["out-dir"]
	hasFormulaMode := visited["checksums"] || visited["formula-out"]

	if hasBuildMode && hasFormulaMode {
		return options{}, errors.New("ambiguous flags: --out-dir cannot be combined with --checksums or --formula-out")
	}
	if !hasBuildMode && !hasFormulaMode {
		return options{}, errors.New("specify either --out-dir (build mode) or --checksums with --formula-out (formula-only mode)")
	}

	if hasBuildMode {
		if visited["no-downgrade"] {
			return options{}, errors.New("ambiguous flags: --no-downgrade cannot be used in build mode")
		}
		if strings.TrimSpace(opts.outDir) == "" || strings.ContainsRune(opts.outDir, '\x00') {
			return options{}, errors.New("--out-dir must be non-empty")
		}
		if strings.TrimSpace(opts.sourceDir) == "" || strings.ContainsRune(opts.sourceDir, '\x00') {
			return options{}, errors.New("--source-dir must be non-empty")
		}
		if strings.TrimSpace(opts.goBin) == "" || strings.ContainsRune(opts.goBin, '\x00') {
			return options{}, errors.New("--go-bin must be non-empty")
		}
		return opts, nil
	}

	if visited["source-dir"] || visited["go-bin"] {
		return options{}, errors.New("ambiguous flags: --source-dir and --go-bin cannot be used in formula-only mode")
	}
	if strings.TrimSpace(opts.checksums) == "" || strings.ContainsRune(opts.checksums, '\x00') {
		return options{}, errors.New("--checksums is required in formula-only mode")
	}
	if strings.TrimSpace(opts.formulaOut) == "" || strings.ContainsRune(opts.formulaOut, '\x00') {
		return options{}, errors.New("--formula-out is required in formula-only mode")
	}
	return opts, nil
}

func validateVersion(version string) (string, error) {
	if !reVersion.MatchString(version) {
		return "", fmt.Errorf("invalid --version %q: must match vMAJOR.MINOR.PATCH[-prerelease]", version)
	}
	return strings.TrimPrefix(version, "v"), nil
}

func validateRepo(repo string) error {
	if !reRepo.MatchString(repo) {
		return fmt.Errorf("invalid --repo %q: must match owner/name", repo)
	}
	owner, name, _ := strings.Cut(repo, "/")
	if owner == "." || owner == ".." || name == "." || name == ".." ||
		strings.Contains(owner, "..") || strings.Contains(name, "..") {
		return fmt.Errorf("invalid --repo %q: path traversal segments are not allowed", repo)
	}
	return nil
}

func archiveStem(versionNoV string, t target) string {
	return fmt.Sprintf("%s_%s_%s_%s", binaryName, versionNoV, t.GOOS, t.GOARCH)
}

func archiveFilename(versionNoV string, t target) string {
	return archiveStem(versionNoV, t) + ".tar.gz"
}

func runBuildAndPackage(opts options, versionNoV string) error {
	sourceAbs, err := filepath.Abs(opts.sourceDir)
	if err != nil {
		return fmt.Errorf("resolve source dir: %w", err)
	}
	outAbs, err := filepath.Abs(opts.outDir)
	if err != nil {
		return fmt.Errorf("resolve out dir: %w", err)
	}

	readmePath := filepath.Join(sourceAbs, "README.md")
	licensePath := filepath.Join(sourceAbs, "LICENSE")
	readmeData, err := readRegularFile(readmePath)
	if err != nil {
		return fmt.Errorf("read README.md: %w", err)
	}
	licenseData, err := readRegularFile(licensePath)
	if err != nil {
		return fmt.Errorf("read LICENSE: %w", err)
	}

	if err := os.MkdirAll(outAbs, 0o755); err != nil {
		return fmt.Errorf("create out dir: %w", err)
	}

	tmpDir, err := os.MkdirTemp("", "ssh-approval-release-*")
	if err != nil {
		return fmt.Errorf("create temp build dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	checksums := make(map[target]string, len(releaseTargets))
	for _, t := range releaseTargets {
		binPath := filepath.Join(tmpDir, fmt.Sprintf("%s_%s_%s", binaryName, t.GOOS, t.GOARCH))
		if err := buildBinary(opts.goBin, sourceAbs, binPath, opts.version, t); err != nil {
			return fmt.Errorf("build %s/%s: %w", t.GOOS, t.GOARCH, err)
		}
		binData, err := readRegularFile(binPath)
		if err != nil {
			return fmt.Errorf("read built binary for %s/%s: %w", t.GOOS, t.GOARCH, err)
		}

		tarName := archiveFilename(versionNoV, t)
		tarPath := filepath.Join(outAbs, tarName)
		sum, err := writeTargetArchive(tarPath, archiveStem(versionNoV, t), binData, readmeData, licenseData)
		if err != nil {
			return fmt.Errorf("package %s: %w", tarName, err)
		}
		checksums[t] = sum
	}

	sumsContent := formatChecksums(versionNoV, checksums)
	sumsPath := filepath.Join(outAbs, "SHA256SUMS")
	if err := writeFileAtomic(sumsPath, []byte(sumsContent), 0o644); err != nil {
		return fmt.Errorf("write SHA256SUMS: %w", err)
	}

	formula, err := renderFormula(opts.version, versionNoV, opts.repo, checksums)
	if err != nil {
		return fmt.Errorf("render formula: %w", err)
	}
	formulaPath := filepath.Join(outAbs, "Formula", binaryName+".rb")
	if err := writeFileAtomic(formulaPath, []byte(formula), 0o644); err != nil {
		return fmt.Errorf("write formula: %w", err)
	}

	return nil
}

func runFormulaFromChecksums(opts options, versionNoV string) (bool, string, error) {
	raw, err := os.ReadFile(opts.checksums)
	if err != nil {
		return false, "", fmt.Errorf("read checksums: %w", err)
	}
	checksums, err := parseChecksums(string(raw), versionNoV)
	if err != nil {
		return false, "", err
	}
	formula, err := renderFormula(opts.version, versionNoV, opts.repo, checksums)
	if err != nil {
		return false, "", fmt.Errorf("render formula: %w", err)
	}
	if opts.noDowngrade {
		candidateVer, err := parseStableSemver(versionNoV)
		if err != nil {
			return false, "", fmt.Errorf("--no-downgrade requires a stable release version: %w", err)
		}
		existingRaw, exists, err := readExistingFormula(opts.formulaOut)
		if err != nil {
			return false, "", err
		}
		if exists {
			existingVerStr, err := extractFormulaVersion(string(existingRaw))
			if err != nil {
				return false, "", fmt.Errorf("inspect existing formula %s: %w", opts.formulaOut, err)
			}
			existingVer, err := parseStableSemver(existingVerStr)
			if err != nil {
				return false, "", fmt.Errorf("inspect existing formula %s: %w", opts.formulaOut, err)
			}
			if compareStableSemver(candidateVer, existingVer) < 0 {
				return true, existingVerStr, nil
			}
		}
	}
	if err := writeFileAtomic(opts.formulaOut, []byte(formula), 0o644); err != nil {
		return false, "", fmt.Errorf("write formula: %w", err)
	}
	return false, "", nil
}

type stableSemver struct {
	major uint64
	minor uint64
	patch uint64
}

func parseStableSemver(raw string) (stableSemver, error) {
	m := reStableSemver.FindStringSubmatch(raw)
	if m == nil {
		return stableSemver{}, fmt.Errorf("invalid stable semver %q: must match MAJOR.MINOR.PATCH", raw)
	}
	major, err := strconv.ParseUint(m[1], 10, 64)
	if err != nil {
		return stableSemver{}, fmt.Errorf("invalid major version in %q: %w", raw, err)
	}
	minor, err := strconv.ParseUint(m[2], 10, 64)
	if err != nil {
		return stableSemver{}, fmt.Errorf("invalid minor version in %q: %w", raw, err)
	}
	patch, err := strconv.ParseUint(m[3], 10, 64)
	if err != nil {
		return stableSemver{}, fmt.Errorf("invalid patch version in %q: %w", raw, err)
	}
	return stableSemver{major: major, minor: minor, patch: patch}, nil
}

func compareStableSemver(a, b stableSemver) int {
	if c := cmp.Compare(a.major, b.major); c != 0 {
		return c
	}
	if c := cmp.Compare(a.minor, b.minor); c != 0 {
		return c
	}
	return cmp.Compare(a.patch, b.patch)
}

func readExistingFormula(path string) ([]byte, bool, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("lstat existing formula %q: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, false, fmt.Errorf("existing formula %q is not a regular file", path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, false, fmt.Errorf("read existing formula %q: %w", path, err)
	}
	return raw, true, nil
}

func extractFormulaVersion(content string) (string, error) {
	var found string
	matches := 0
	for idx, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSuffix(rawLine, "\r")
		if !reVersionStmt.MatchString(line) {
			continue
		}
		m := reFormulaVersion.FindStringSubmatch(line)
		if m == nil {
			return "", fmt.Errorf("non-canonical version statement on line %d in existing formula", idx+1)
		}
		matches++
		if matches > 1 {
			return "", errors.New("duplicate version line in existing formula")
		}
		found = m[1]
	}
	if matches != 1 {
		return "", errors.New("missing version line in existing formula")
	}
	return found, nil
}

func readRegularFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	return os.ReadFile(path)
}

func buildBinary(goBin, sourceDir, outPath, version string, t target) error {
	ldflags := fmt.Sprintf("-s -w -X main.version=%s", version)
	cmd := exec.Command(
		goBin,
		"build",
		"-buildvcs=false",
		"-trimpath",
		"-ldflags", ldflags,
		"-o", outPath,
		"./cmd/ssh-approval",
	)
	cmd.Dir = sourceDir
	cmd.Env = mergeEnv(os.Environ(), map[string]string{
		"CGO_ENABLED": "0",
		"GOOS":        t.GOOS,
		"GOARCH":      t.GOARCH,
	})
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("%w: %s", err, msg)
		}
		return err
	}
	return nil
}

func mergeEnv(base []string, overrides map[string]string) []string {
	result := make([]string, 0, len(base)+len(overrides))
	for _, entry := range base {
		key, _, ok := strings.Cut(entry, "=")
		if ok {
			if _, overridden := overrides[key]; overridden {
				continue
			}
		}
		result = append(result, entry)
	}
	keys := make([]string, 0, len(overrides))
	for k := range overrides {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		result = append(result, k+"="+overrides[k])
	}
	return result
}

type archiveEntry struct {
	name string
	mode int64
	data []byte
}

func writeTargetArchive(destPath, topDir string, binData, readmeData, licenseData []byte) (string, error) {
	entries := []archiveEntry{
		{name: topDir + "/" + binaryName, mode: 0o755, data: binData},
		{name: topDir + "/README.md", mode: 0o644, data: readmeData},
		{name: topDir + "/LICENSE", mode: 0o644, data: licenseData},
	}

	dir := filepath.Dir(destPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}

	tmp, err := os.CreateTemp(dir, ".tmp-archive-*")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	hasher := sha256.New()
	mw := io.MultiWriter(tmp, hasher)

	gw, err := gzip.NewWriterLevel(mw, gzip.BestCompression)
	if err != nil {
		_ = tmp.Close()
		return "", err
	}
	gw.ModTime = time.Unix(0, 0).UTC()
	gw.Name = ""
	gw.Comment = ""
	gw.OS = 255

	tw := tar.NewWriter(gw)
	zeroTime := time.Unix(0, 0).UTC()

	if err := tw.WriteHeader(&tar.Header{
		Typeflag: tar.TypeDir,
		Name:     topDir + "/",
		Mode:     0o755,
		Uid:      0,
		Gid:      0,
		Uname:    "",
		Gname:    "",
		ModTime:  zeroTime,
	}); err != nil {
		_ = tw.Close()
		_ = gw.Close()
		_ = tmp.Close()
		return "", err
	}

	for _, e := range entries {
		hdr := &tar.Header{
			Typeflag: tar.TypeReg,
			Name:     e.name,
			Size:     int64(len(e.data)),
			Mode:     e.mode,
			Uid:      0,
			Gid:      0,
			Uname:    "",
			Gname:    "",
			ModTime:  zeroTime,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			_ = tw.Close()
			_ = gw.Close()
			_ = tmp.Close()
			return "", err
		}
		if _, err := io.Copy(tw, bytes.NewReader(e.data)); err != nil {
			_ = tw.Close()
			_ = gw.Close()
			_ = tmp.Close()
			return "", err
		}
	}

	if err := tw.Close(); err != nil {
		_ = gw.Close()
		_ = tmp.Close()
		return "", err
	}
	if err := gw.Close(); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		return "", err
	}
	cleanup = false

	return hex.EncodeToString(hasher.Sum(nil)), nil
}

func formatChecksums(versionNoV string, checksums map[target]string) string {
	type line struct {
		file string
		sum  string
	}
	lines := make([]line, 0, len(releaseTargets))
	for _, t := range releaseTargets {
		lines = append(lines, line{
			file: archiveFilename(versionNoV, t),
			sum:  checksums[t],
		})
	}
	slices.SortFunc(lines, func(a, b line) int {
		return strings.Compare(a.file, b.file)
	})

	var b strings.Builder
	for _, l := range lines {
		fmt.Fprintf(&b, "%s  %s\n", l.sum, l.file)
	}
	return b.String()
}

func parseChecksums(content, versionNoV string) (map[target]string, error) {
	byFile := make(map[string]string)
	for idx, rawLine := range strings.Split(content, "\n") {
		if rawLine == "" {
			continue
		}
		m := reSumLine.FindStringSubmatch(rawLine)
		if m == nil {
			return nil, fmt.Errorf("invalid SHA256SUMS line %d: expected '<64-hex>  <filename>'", idx+1)
		}
		sum, filename := m[1], m[2]
		if _, exists := byFile[filename]; exists {
			return nil, fmt.Errorf("duplicate filename in SHA256SUMS: %s", filename)
		}
		byFile[filename] = sum
	}

	result := make(map[target]string, len(releaseTargets))
	for _, t := range releaseTargets {
		filename := archiveFilename(versionNoV, t)
		sum, ok := byFile[filename]
		if !ok {
			return nil, fmt.Errorf("missing required target archive in SHA256SUMS: %s", filename)
		}
		result[t] = sum
	}
	if len(byFile) != len(releaseTargets) {
		expected := make(map[string]struct{}, len(releaseTargets))
		for _, t := range releaseTargets {
			expected[archiveFilename(versionNoV, t)] = struct{}{}
		}
		extras := make([]string, 0, len(byFile)-len(releaseTargets))
		for filename := range byFile {
			if _, ok := expected[filename]; !ok {
				extras = append(extras, filename)
			}
		}
		slices.Sort(extras)
		return nil, fmt.Errorf("unexpected extra entries in SHA256SUMS: %s", strings.Join(extras, ", "))
	}
	return result, nil
}

func renderFormula(version, versionNoV, repo string, checksums map[target]string) (string, error) {
	gotVersionNoV, err := validateVersion(version)
	if err != nil {
		return "", err
	}
	if gotVersionNoV != versionNoV {
		return "", fmt.Errorf("version mismatch: %q vs %q", version, versionNoV)
	}
	if err := validateRepo(repo); err != nil {
		return "", err
	}

	get := func(goos, goarch string) (string, string, error) {
		t := target{GOOS: goos, GOARCH: goarch}
		sum, ok := checksums[t]
		if !ok {
			return "", "", fmt.Errorf("missing checksum for %s/%s", goos, goarch)
		}
		if !reSHA256.MatchString(sum) {
			return "", "", fmt.Errorf("invalid checksum for %s/%s: %q", goos, goarch, sum)
		}
		url := fmt.Sprintf("https://github.com/%s/releases/download/%s/%s", repo, version, archiveFilename(versionNoV, t))
		return url, sum, nil
	}

	darwinArmURL, darwinArmSHA, err := get("darwin", "arm64")
	if err != nil {
		return "", err
	}
	darwinAmdURL, darwinAmdSHA, err := get("darwin", "amd64")
	if err != nil {
		return "", err
	}
	linuxArmURL, linuxArmSHA, err := get("linux", "arm64")
	if err != nil {
		return "", err
	}
	linuxAmdURL, linuxAmdSHA, err := get("linux", "amd64")
	if err != nil {
		return "", err
	}

	var b strings.Builder
	fmt.Fprintf(&b, "class SshApproval < Formula\n")
	fmt.Fprintf(&b, "  desc \"Task-scoped SSH signing approval forwarding between two trusted Macs\"\n")
	fmt.Fprintf(&b, "  homepage \"https://github.com/%s\"\n", repo)
	fmt.Fprintf(&b, "  version \"%s\"\n", versionNoV)
	fmt.Fprintf(&b, "  license \"MIT\"\n\n")
	fmt.Fprintf(&b, "  on_macos do\n")
	fmt.Fprintf(&b, "    on_arm do\n")
	fmt.Fprintf(&b, "      url \"%s\"\n", darwinArmURL)
	fmt.Fprintf(&b, "      sha256 \"%s\"\n", darwinArmSHA)
	fmt.Fprintf(&b, "    end\n\n")
	fmt.Fprintf(&b, "    on_intel do\n")
	fmt.Fprintf(&b, "      url \"%s\"\n", darwinAmdURL)
	fmt.Fprintf(&b, "      sha256 \"%s\"\n", darwinAmdSHA)
	fmt.Fprintf(&b, "    end\n")
	fmt.Fprintf(&b, "  end\n\n")
	fmt.Fprintf(&b, "  on_linux do\n")
	fmt.Fprintf(&b, "    on_arm do\n")
	fmt.Fprintf(&b, "      url \"%s\"\n", linuxArmURL)
	fmt.Fprintf(&b, "      sha256 \"%s\"\n", linuxArmSHA)
	fmt.Fprintf(&b, "    end\n\n")
	fmt.Fprintf(&b, "    on_intel do\n")
	fmt.Fprintf(&b, "      url \"%s\"\n", linuxAmdURL)
	fmt.Fprintf(&b, "      sha256 \"%s\"\n", linuxAmdSHA)
	fmt.Fprintf(&b, "    end\n")
	fmt.Fprintf(&b, "  end\n\n")
	fmt.Fprintf(&b, "  def install\n")
	fmt.Fprintf(&b, "    bin.install \"ssh-approval\"\n")
	fmt.Fprintf(&b, "  end\n\n")
	fmt.Fprintf(&b, "  test do\n")
	fmt.Fprintf(&b, "    assert_match \"ssh-approval v#{version}\", shell_output(\"#{bin}/ssh-approval version\")\n")
	fmt.Fprintf(&b, "    assert_match \"Usage: ssh-approval\", shell_output(\"#{bin}/ssh-approval --help\")\n")
	fmt.Fprintf(&b, "  end\n")
	fmt.Fprintf(&b, "end\n")
	return b.String(), nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("destination %q is not a regular file", path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("lstat destination %q: %w", path, err)
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-release-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
