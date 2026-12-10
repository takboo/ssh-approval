package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestValidateVersion(t *testing.T) {
	valid := map[string]string{
		"v0.1.0":          "0.1.0",
		"v1.2.3":          "1.2.3",
		"v10.20.30":       "10.20.30",
		"v0.1.0-rc.1":     "0.1.0-rc.1",
		"v0.0.0-ci":       "0.0.0-ci",
		"v2.0.0-alpha-1":  "2.0.0-alpha-1",
		"v1.0.0-beta.2.3": "1.0.0-beta.2.3",
	}
	for input, want := range valid {
		got, err := validateVersion(input)
		if err != nil {
			t.Errorf("validateVersion(%q) unexpected error: %v", input, err)
		}
		if got != want {
			t.Errorf("validateVersion(%q) = %q, want %q", input, got, want)
		}
	}

	invalid := []string{
		"",
		"0.1.0",
		"v0.1",
		"v0.1.0.0",
		"v0.1.0 ",
		" v0.1.0",
		"v0.1.0\n",
		"v0.1.0\x00",
		"v0.1.0-",
		"v0.1.0-rc..1",
		"v0.1.0-.rc1",
		"v0.1.0-rc1.",
		"v0.1.0+build",
		"v0.1.0/bad",
		"v0.1.0\"inject",
	}
	for _, input := range invalid {
		if _, err := validateVersion(input); err == nil {
			t.Errorf("validateVersion(%q) succeeded, want error", input)
		}
	}
}

func TestValidateRepo(t *testing.T) {
	valid := []string{
		"takboo/ssh-approval",
		"owner_1/repo.name-2",
		"A/B",
	}
	for _, input := range valid {
		if err := validateRepo(input); err != nil {
			t.Errorf("validateRepo(%q) unexpected error: %v", input, err)
		}
	}

	invalid := []string{
		"",
		"takboo",
		"takboo/",
		"/ssh-approval",
		"a/b/c",
		"../ssh-approval",
		"takboo/..",
		"takboo/.",
		"./ssh-approval",
		"tak..boo/ssh-approval",
		"takboo/ssh..approval",
		"takboo/ssh approval",
		"takboo/ssh-approval\n",
		"https://github.com/takboo/ssh-approval",
	}
	for _, input := range invalid {
		if err := validateRepo(input); err == nil {
			t.Errorf("validateRepo(%q) succeeded, want error", input)
		}
	}
}

func sampleChecksums() map[target]string {
	return map[target]string{
		{GOOS: "darwin", GOARCH: "arm64"}: strings.Repeat("a", 64),
		{GOOS: "darwin", GOARCH: "amd64"}: strings.Repeat("b", 64),
		{GOOS: "linux", GOARCH: "arm64"}:  strings.Repeat("c", 64),
		{GOOS: "linux", GOARCH: "amd64"}:  strings.Repeat("d", 64),
	}
}

func TestParseChecksums(t *testing.T) {
	want := sampleChecksums()
	formatted := formatChecksums("0.2.0", want)

	got, err := parseChecksums(formatted, "0.2.0")
	if err != nil {
		t.Fatalf("parseChecksums valid input failed: %v", err)
	}
	for _, tgt := range releaseTargets {
		if got[tgt] != want[tgt] {
			t.Errorf("checksum[%v] = %q, want %q", tgt, got[tgt], want[tgt])
		}
	}

	cases := []struct {
		name    string
		content string
	}{
		{
			name:    "empty",
			content: "",
		},
		{
			name:    "malformed hex too short",
			content: "abcd  ssh-approval_0.2.0_darwin_arm64.tar.gz\n",
		},
		{
			name:    "uppercase hex rejected",
			content: strings.Repeat("A", 64) + "  ssh-approval_0.2.0_darwin_arm64.tar.gz\n",
		},
		{
			name:    "single space separator rejected",
			content: strings.Repeat("a", 64) + " ssh-approval_0.2.0_darwin_arm64.tar.gz\n",
		},
		{
			name:    "duplicate filename rejected",
			content: formatted + strings.Repeat("a", 64) + "  ssh-approval_0.2.0_darwin_arm64.tar.gz\n",
		},
		{
			name: "missing required target fails closed",
			content: strings.Join([]string{
				strings.Repeat("a", 64) + "  ssh-approval_0.2.0_darwin_arm64.tar.gz",
				strings.Repeat("b", 64) + "  ssh-approval_0.2.0_darwin_amd64.tar.gz",
				strings.Repeat("c", 64) + "  ssh-approval_0.2.0_linux_arm64.tar.gz",
			}, "\n") + "\n",
		},
		{
			name:    "path separator in filename rejected",
			content: strings.Repeat("a", 64) + "  ../ssh-approval_0.2.0_darwin_arm64.tar.gz\n",
		},
		{
			name:    "crlf rejected",
			content: strings.ReplaceAll(formatted, "\n", "\r\n"),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseChecksums(tc.content, "0.2.0"); err == nil {
				t.Errorf("parseChecksums(%s) succeeded, want error", tc.name)
			}
		})
	}
}

func TestParseChecksumsRejectsExtraLines(t *testing.T) {
	formatted := formatChecksums("0.2.0", sampleChecksums())
	withExtra := formatted +
		strings.Repeat("e", 64) + "  ssh-approval_0.2.0_windows_amd64.tar.gz\n" +
		strings.Repeat("f", 64) + "  extra.tar.gz\n"

	_, err := parseChecksums(withExtra, "0.2.0")
	if err == nil {
		t.Fatal("parseChecksums with extra lines succeeded, want error")
	}
	if !strings.Contains(err.Error(), "unexpected extra entries") {
		t.Errorf("error = %q, want mention of unexpected extra entries", err.Error())
	}
	if !strings.Contains(err.Error(), "extra.tar.gz, ssh-approval_0.2.0_windows_amd64.tar.gz") {
		t.Errorf("error = %q, want sorted unexpected filenames", err.Error())
	}
}

func TestRenderFormula(t *testing.T) {
	sums := sampleChecksums()
	formula, err := renderFormula("v0.1.0", "0.1.0", "takboo/ssh-approval", sums)
	if err != nil {
		t.Fatalf("renderFormula failed: %v", err)
	}

	mustContain := []string{
		`class SshApproval < Formula`,
		`desc "Task-scoped SSH signing approval forwarding between two trusted Macs"`,
		`homepage "https://github.com/takboo/ssh-approval"`,
		`version "0.1.0"`,
		`license "MIT"`,
		`https://github.com/takboo/ssh-approval/releases/download/v0.1.0/ssh-approval_0.1.0_darwin_arm64.tar.gz`,
		`sha256 "` + sums[target{GOOS: "darwin", GOARCH: "arm64"}] + `"`,
		`https://github.com/takboo/ssh-approval/releases/download/v0.1.0/ssh-approval_0.1.0_darwin_amd64.tar.gz`,
		`sha256 "` + sums[target{GOOS: "darwin", GOARCH: "amd64"}] + `"`,
		`https://github.com/takboo/ssh-approval/releases/download/v0.1.0/ssh-approval_0.1.0_linux_arm64.tar.gz`,
		`sha256 "` + sums[target{GOOS: "linux", GOARCH: "arm64"}] + `"`,
		`https://github.com/takboo/ssh-approval/releases/download/v0.1.0/ssh-approval_0.1.0_linux_amd64.tar.gz`,
		`sha256 "` + sums[target{GOOS: "linux", GOARCH: "amd64"}] + `"`,
		`def install`,
		`bin.install "ssh-approval"`,
		`test do`,
		`assert_match "ssh-approval v#{version}", shell_output("#{bin}/ssh-approval version")`,
		`assert_match "Usage: ssh-approval", shell_output("#{bin}/ssh-approval --help")`,
	}
	for _, snippet := range mustContain {
		if !strings.Contains(formula, snippet) {
			t.Errorf("formula missing %q\n---\n%s", snippet, formula)
		}
	}

	if rubyPath, err := exec.LookPath("ruby"); err == nil {
		tmp := filepath.Join(t.TempDir(), "ssh-approval.rb")
		if err := os.WriteFile(tmp, []byte(formula), 0o644); err != nil {
			t.Fatalf("write temp formula: %v", err)
		}
		out, err := exec.Command(rubyPath, "-c", tmp).CombinedOutput()
		if err != nil {
			t.Fatalf("ruby -c failed: %v\n%s", err, string(out))
		}
	}

	// Fail closed when a target checksum is missing or invalid.
	incomplete := sampleChecksums()
	delete(incomplete, target{GOOS: "linux", GOARCH: "arm64"})
	if _, err := renderFormula("v0.1.0", "0.1.0", "takboo/ssh-approval", incomplete); err == nil {
		t.Error("renderFormula succeeded with missing checksum, want error")
	}

	badHex := sampleChecksums()
	badHex[target{GOOS: "linux", GOARCH: "arm64"}] = "not-a-sha"
	if _, err := renderFormula("v0.1.0", "0.1.0", "takboo/ssh-approval", badHex); err == nil {
		t.Error("renderFormula succeeded with invalid checksum, want error")
	}
}

func TestWriteTargetArchiveDeterministic(t *testing.T) {
	dir := t.TempDir()
	p1 := filepath.Join(dir, "one.tar.gz")
	p2 := filepath.Join(dir, "two.tar.gz")

	binData := []byte("#!/bin/sh\necho hi\n")
	readmeData := []byte("# README\n")
	licenseData := []byte("MIT\n")
	topDir := "ssh-approval_0.1.0_darwin_arm64"

	sum1, err := writeTargetArchive(p1, topDir, binData, readmeData, licenseData)
	if err != nil {
		t.Fatalf("writeTargetArchive #1 failed: %v", err)
	}
	sum2, err := writeTargetArchive(p2, topDir, binData, readmeData, licenseData)
	if err != nil {
		t.Fatalf("writeTargetArchive #2 failed: %v", err)
	}
	if sum1 != sum2 {
		t.Fatalf("archive checksums differ across identical runs: %s vs %s", sum1, sum2)
	}

	raw1, err := os.ReadFile(p1)
	if err != nil {
		t.Fatalf("read p1: %v", err)
	}
	raw2, err := os.ReadFile(p2)
	if err != nil {
		t.Fatalf("read p2: %v", err)
	}
	if !bytes.Equal(raw1, raw2) {
		t.Fatal("archive bytes differ across identical runs")
	}

	computed := sha256.Sum256(raw1)
	if got := hex.EncodeToString(computed[:]); got != sum1 {
		t.Fatalf("returned sha256 %s != actual file sha256 %s", sum1, got)
	}

	gr, err := gzip.NewReader(bytes.NewReader(raw1))
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	defer gr.Close()

	tr := tar.NewReader(gr)
	type gotEntry struct {
		typeflag byte
		mode     int64
		body     string
	}
	entries := make(map[string]gotEntry)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("tar.Next: %v", err)
		}
		if hdr.Uid != 0 || hdr.Gid != 0 || hdr.Uname != "" || hdr.Gname != "" {
			t.Errorf("entry %q has non-zero ownership: uid=%d gid=%d uname=%q gname=%q",
				hdr.Name, hdr.Uid, hdr.Gid, hdr.Uname, hdr.Gname)
		}
		if !hdr.ModTime.Equal(time.Unix(0, 0).UTC()) {
			t.Errorf("entry %q has non-zero ModTime: %v", hdr.Name, hdr.ModTime)
		}
		if !strings.HasPrefix(hdr.Name, topDir+"/") {
			t.Errorf("entry %q outside single top-level dir %q", hdr.Name, topDir)
		}
		body, err := io.ReadAll(tr)
		if err != nil {
			t.Fatalf("read tar entry %q: %v", hdr.Name, err)
		}
		entries[hdr.Name] = gotEntry{
			typeflag: hdr.Typeflag,
			mode:     hdr.Mode,
			body:     string(body),
		}
	}

	wantEntries := map[string]gotEntry{
		topDir + "/":             {typeflag: tar.TypeDir, mode: 0o755, body: ""},
		topDir + "/ssh-approval": {typeflag: tar.TypeReg, mode: 0o755, body: string(binData)},
		topDir + "/README.md":    {typeflag: tar.TypeReg, mode: 0o644, body: string(readmeData)},
		topDir + "/LICENSE":      {typeflag: tar.TypeReg, mode: 0o644, body: string(licenseData)},
	}
	if len(entries) != len(wantEntries) {
		t.Fatalf("got %d tar entries, want %d: %+v", len(entries), len(wantEntries), entries)
	}
	for name, want := range wantEntries {
		got, ok := entries[name]
		if !ok {
			t.Errorf("missing tar entry %q", name)
			continue
		}
		if got != want {
			t.Errorf("entry %q = %+v, want %+v", name, got, want)
		}
	}
}

func TestRunCLIUsageAndModes(t *testing.T) {
	badArgCases := []struct {
		name string
		args []string
	}{
		{
			name: "missing all flags",
			args: nil,
		},
		{
			name: "missing version",
			args: []string{"--repo", "takboo/ssh-approval", "--out-dir", "/tmp/out"},
		},
		{
			name: "missing repo",
			args: []string{"--version", "v0.1.0", "--out-dir", "/tmp/out"},
		},
		{
			name: "neither build nor formula mode",
			args: []string{"--version", "v0.1.0", "--repo", "takboo/ssh-approval"},
		},
		{
			name: "both out-dir and checksums",
			args: []string{"--version", "v0.1.0", "--repo", "takboo/ssh-approval", "--out-dir", "/tmp/out", "--checksums", "/tmp/sums", "--formula-out", "/tmp/f.rb"},
		},
		{
			name: "out-dir with formula-out",
			args: []string{"--version", "v0.1.0", "--repo", "takboo/ssh-approval", "--out-dir", "/tmp/out", "--formula-out", "/tmp/f.rb"},
		},
		{
			name: "checksums without formula-out",
			args: []string{"--version", "v0.1.0", "--repo", "takboo/ssh-approval", "--checksums", "/tmp/sums"},
		},
		{
			name: "formula-out without checksums",
			args: []string{"--version", "v0.1.0", "--repo", "takboo/ssh-approval", "--formula-out", "/tmp/f.rb"},
		},
		{
			name: "source-dir in formula-only mode",
			args: []string{"--version", "v0.1.0", "--repo", "takboo/ssh-approval", "--checksums", "/tmp/sums", "--formula-out", "/tmp/f.rb", "--source-dir", "."},
		},
		{
			name: "deprecated opt-out rejected in formula-only mode",
			args: []string{"--version", "v0.1.0", "--repo", "takboo/ssh-approval", "--checksums", "/tmp/sums", "--formula-out", "/tmp/f.rb", "--no-downgrade=false"},
		},
		{
			name: "invalid version",
			args: []string{"--version", "0.1.0", "--repo", "takboo/ssh-approval", "--out-dir", "/tmp/out"},
		},
		{
			name: "invalid repo",
			args: []string{"--version", "v0.1.0", "--repo", "takboo/../evil", "--out-dir", "/tmp/out"},
		},
		{
			name: "unexpected positional arg",
			args: []string{"--version", "v0.1.0", "--repo", "takboo/ssh-approval", "--out-dir", "/tmp/out", "extra"},
		},
	}

	for _, tc := range badArgCases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(tc.args, &stdout, &stderr)
			if code != 2 {
				t.Errorf("run(%v) = %d, want 2 (stderr: %s)", tc.args, code, stderr.String())
			}
		})
	}
}

func TestRunRejectsInvalidStableVersionsInBothModes(t *testing.T) {
	dir := t.TempDir()
	buildArgs := []string{"--source-dir", dir, "--out-dir", filepath.Join(dir, "out")}
	formulaArgs := []string{"--checksums", filepath.Join(dir, "SHA256SUMS"), "--formula-out", filepath.Join(dir, "ssh-approval.rb")}
	for _, tc := range []struct {
		version    string
		diagnostic string
	}{
		{"v0.01.0", "invalid stable semver"},
		{"v18446744073709551616.0.0", "invalid major version"},
	} {
		for mode, modeArgs := range map[string][]string{"build": buildArgs, "formula": formulaArgs} {
			t.Run(tc.version+"/"+mode, func(t *testing.T) {
				var stdout, stderr bytes.Buffer
				args := append([]string{"--version", tc.version, "--repo", "example/ssh-approval"}, modeArgs...)
				if code := run(args, &stdout, &stderr); code != 2 || !strings.Contains(stderr.String(), tc.diagnostic) {
					t.Fatalf("exit %d, stderr %q, want exit 2 with %q", code, stderr.String(), tc.diagnostic)
				}
			})
		}
	}
}

func TestRunFormulaFromChecksumsCLI(t *testing.T) {
	dir := t.TempDir()
	sums := sampleChecksums()
	sumsPath := filepath.Join(dir, "SHA256SUMS")
	formulaOut := filepath.Join(dir, "Formula", "ssh-approval.rb")

	if err := os.WriteFile(sumsPath, []byte(formatChecksums("0.3.0-rc.1", sums)), 0o644); err != nil {
		t.Fatalf("write SHA256SUMS: %v", err)
	}

	args := []string{
		"--version", "v0.3.0-rc.1",
		"--repo", "takboo/ssh-approval",
		"--checksums", sumsPath,
		"--formula-out", formulaOut,
	}
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run returned %d, stderr=%s", code, stderr.String())
	}

	gotBytes, err := os.ReadFile(formulaOut)
	if err != nil {
		t.Fatalf("read rendered formula: %v", err)
	}
	wantFormula, err := renderFormula("v0.3.0-rc.1", "0.3.0-rc.1", "takboo/ssh-approval", sums)
	if err != nil {
		t.Fatalf("renderFormula: %v", err)
	}
	if string(gotBytes) != wantFormula {
		t.Fatalf("rendered formula mismatch:\ngot:\n%s\nwant:\n%s", string(gotBytes), wantFormula)
	}
	if code := run(args, &stdout, &stderr); code != 0 {
		t.Fatalf("rerendering the same prerelease returned %d, stderr=%s", code, stderr.String())
	}

	// Missing checksum file should fail with exit code 1.
	stdout.Reset()
	stderr.Reset()
	code = run([]string{
		"--version", "v0.3.0-rc.1",
		"--repo", "takboo/ssh-approval",
		"--checksums", filepath.Join(dir, "nonexistent"),
		"--formula-out", formulaOut,
	}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("missing checksums returned %d, want 1", code)
	}

	stableFormula, err := renderFormula("v0.2.0", "0.2.0", "takboo/ssh-approval", sums)
	if err != nil {
		t.Fatalf("render stable formula: %v", err)
	}
	if err := os.WriteFile(formulaOut, []byte(stableFormula), 0o644); err != nil {
		t.Fatalf("seed stable formula: %v", err)
	}
	stderr.Reset()
	if code := run(args, &stdout, &stderr); code != 1 || !strings.Contains(stderr.String(), "use a new --formula-out path") {
		t.Fatalf("prerelease replacement returned %d, stderr=%s", code, stderr.String())
	}
	gotBytes, err = os.ReadFile(formulaOut)
	if err != nil || string(gotBytes) != stableFormula {
		t.Fatalf("stable formula changed after prerelease replacement (read error: %v)", err)
	}
}

func TestParseAndCompareStableSemver(t *testing.T) {
	valid := []struct {
		raw   string
		major uint64
		minor uint64
		patch uint64
	}{
		{"0.0.0", 0, 0, 0},
		{"0.1.0", 0, 1, 0},
		{"0.2.0", 0, 2, 0},
		{"0.10.0", 0, 10, 0},
		{"1.2.3", 1, 2, 3},
		{"10.20.30", 10, 20, 30},
	}
	for _, tc := range valid {
		got, err := parseStableSemver(tc.raw)
		if err != nil {
			t.Fatalf("parseStableSemver(%q) unexpected error: %v", tc.raw, err)
		}
		want := stableSemver{major: tc.major, minor: tc.minor, patch: tc.patch}
		if got != want {
			t.Errorf("parseStableSemver(%q) = %+v, want %+v", tc.raw, got, want)
		}
	}

	invalid := []string{
		"",
		"v0.1.0",
		"0.1",
		"0.1.0.0",
		"0.1.0-rc.1",
		"0.1.0+build",
		"01.2.3",
		"0.02.0",
		"0.2.00",
		"not-a-semver",
	}
	for _, raw := range invalid {
		if _, err := parseStableSemver(raw); err == nil {
			t.Errorf("parseStableSemver(%q) succeeded, want error", raw)
		}
	}

	cmpCases := []struct {
		a, b string
		want int
	}{
		{"0.1.0", "0.2.0", -1},
		{"0.2.0", "0.1.0", 1},
		{"0.2.0", "0.2.0", 0},
		{"0.2.0", "0.10.0", -1},
		{"0.10.0", "0.2.0", 1},
		{"0.2.9", "0.2.10", -1},
		{"0.9.9", "1.0.0", -1},
		{"2.0.0", "1.99.99", 1},
	}
	for _, tc := range cmpCases {
		va, err := parseStableSemver(tc.a)
		if err != nil {
			t.Fatalf("parseStableSemver(%q): %v", tc.a, err)
		}
		vb, err := parseStableSemver(tc.b)
		if err != nil {
			t.Fatalf("parseStableSemver(%q): %v", tc.b, err)
		}
		if got := compareStableSemver(va, vb); got != tc.want {
			t.Errorf("compareStableSemver(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestExtractFormulaVersion(t *testing.T) {
	rendered, err := renderFormula("v0.2.0", "0.2.0", "takboo/ssh-approval", sampleChecksums())
	if err != nil {
		t.Fatalf("renderFormula: %v", err)
	}
	got, err := extractFormulaVersion(rendered)
	if err != nil {
		t.Fatalf("extractFormulaVersion(rendered) unexpected error: %v", err)
	}
	if got != "0.2.0" {
		t.Fatalf("extractFormulaVersion(rendered) = %q, want %q", got, "0.2.0")
	}

	// Leading/trailing whitespace and CRLF should parse cleanly.
	got, err = extractFormulaVersion("class SshApproval < Formula\r\n\tversion   \"1.10.2\"  \r\nend\r\n")
	if err != nil {
		t.Fatalf("extractFormulaVersion(whitespace/crlf) unexpected error: %v", err)
	}
	if got != "1.10.2" {
		t.Fatalf("extractFormulaVersion(whitespace/crlf) = %q, want %q", got, "1.10.2")
	}

	// Non-version identifiers starting with "version" must not trigger false positives.
	got, err = extractFormulaVersion("class SshApproval < Formula\n  version \"1.2.3\"\n  version_foo \"9.9.9\"\n  version?\n  version!\nend\n")
	if err != nil {
		t.Fatalf("extractFormulaVersion(identifiers) unexpected error: %v", err)
	}
	if got != "1.2.3" {
		t.Fatalf("extractFormulaVersion(identifiers) = %q, want %q", got, "1.2.3")
	}

	badCases := []struct {
		name    string
		content string
	}{
		{
			name:    "empty",
			content: "",
		},
		{
			name:    "missing version line",
			content: "class SshApproval < Formula\n  license \"MIT\"\nend\n",
		},
		{
			name:    "duplicate version lines",
			content: "class SshApproval < Formula\n  version \"0.1.0\"\n  version \"0.2.0\"\nend\n",
		},
		{
			name:    "empty version quotes",
			content: "class SshApproval < Formula\n  version \"\"\nend\n",
		},
		{
			name:    "trailing comment on version line",
			content: "class SshApproval < Formula\n  version \"0.2.0\" # comment\nend\n",
		},
		{
			name:    "canonical version plus commented version statement",
			content: "class SshApproval < Formula\n  version \"0.1.0\"\n  version \"0.10.0\" # current version\nend\n",
		},
		{
			name:    "single-quoted version statement",
			content: "class SshApproval < Formula\n  version '0.10.0'\nend\n",
		},
		{
			name:    "parenthesized version statement",
			content: "class SshApproval < Formula\n  version(\"0.10.0\")\nend\n",
		},
		{
			name:    "assignment version statement",
			content: "class SshApproval < Formula\n  version = \"0.10.0\"\nend\n",
		},
		{
			name:    "canonical version plus single-quoted version statement",
			content: "class SshApproval < Formula\n  version \"0.1.0\"\n  version '0.10.0'\nend\n",
		},
		{
			name:    "canonical version plus parenthesized version statement",
			content: "class SshApproval < Formula\n  version \"0.1.0\"\n  version(\"0.10.0\")\nend\n",
		},
		{
			name:    "canonical version plus assignment version statement",
			content: "class SshApproval < Formula\n  version \"0.1.0\"\n  version = \"0.10.0\"\nend\n",
		},
		{
			name:    "canonical version plus double-quoted version without space",
			content: "class SshApproval < Formula\n  version \"0.1.0\"\n  version\"0.10.0\"\nend\n",
		},
		{
			name:    "canonical version plus single-quoted version without space",
			content: "class SshApproval < Formula\n  version \"0.1.0\"\n  version'0.10.0'\nend\n",
		},
		{
			name:    "canonical version plus percent-quoted version without space",
			content: "class SshApproval < Formula\n  version \"0.1.0\"\n  version%q(0.10.0)\nend\n",
		},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if v, err := extractFormulaVersion(tc.content); err == nil {
				t.Errorf("extractFormulaVersion(%s) = %q, want error", tc.name, v)
			}
		})
	}
}

func TestRunFormulaNoDowngradeCLI(t *testing.T) {
	writeChecksums := func(t *testing.T, dir, versionNoV string, sums map[target]string) string {
		t.Helper()
		p := filepath.Join(dir, "SHA256SUMS-"+versionNoV)
		if err := os.WriteFile(p, []byte(formatChecksums(versionNoV, sums)), 0o644); err != nil {
			t.Fatalf("write checksums %s: %v", versionNoV, err)
		}
		return p
	}

	mustRender := func(t *testing.T, version string, sums map[target]string) string {
		t.Helper()
		f, err := renderFormula(version, strings.TrimPrefix(version, "v"), "takboo/ssh-approval", sums)
		if err != nil {
			t.Fatalf("renderFormula(%s): %v", version, err)
		}
		return f
	}

	sums := sampleChecksums()

	t.Run("no existing formula writes cleanly", func(t *testing.T) {
		dir := t.TempDir()
		sumsPath := writeChecksums(t, dir, "0.1.0", sums)
		formulaOut := filepath.Join(dir, "Formula", "ssh-approval.rb")

		var stdout, stderr bytes.Buffer
		code := run([]string{
			"--version", "v0.1.0",
			"--repo", "takboo/ssh-approval",
			"--checksums", sumsPath,
			"--formula-out", formulaOut,
		}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("run returned %d, stderr=%s", code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "rendered formula:") {
			t.Errorf("stdout = %q, want rendered formula notice", stdout.String())
		}
		got, err := os.ReadFile(formulaOut)
		if err != nil {
			t.Fatalf("read formula: %v", err)
		}
		if want := mustRender(t, "v0.1.0", sums); string(got) != want {
			t.Fatalf("formula mismatch:\ngot:\n%s\nwant:\n%s", string(got), want)
		}
	})

	t.Run("upgrade 0.1.0 to 0.2.0 and 0.2.0 to 0.10.0 updates formula", func(t *testing.T) {
		dir := t.TempDir()
		formulaOut := filepath.Join(dir, "Formula", "ssh-approval.rb")
		if err := os.MkdirAll(filepath.Dir(formulaOut), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(formulaOut, []byte(mustRender(t, "v0.1.0", sums)), 0o644); err != nil {
			t.Fatalf("seed formula: %v", err)
		}

		for _, ver := range []string{"v0.2.0", "v0.10.0"} {
			verNoV := strings.TrimPrefix(ver, "v")
			sumsPath := writeChecksums(t, dir, verNoV, sums)
			var stdout, stderr bytes.Buffer
			code := run([]string{
				"--version", ver,
				"--repo", "takboo/ssh-approval",
				"--checksums", sumsPath,
				"--formula-out", formulaOut,
			}, &stdout, &stderr)
			if code != 0 {
				t.Fatalf("upgrade to %s returned %d, stderr=%s", ver, code, stderr.String())
			}
			if !strings.Contains(stdout.String(), "rendered formula:") {
				t.Errorf("upgrade to %s stdout = %q, want rendered formula notice", ver, stdout.String())
			}
			got, err := os.ReadFile(formulaOut)
			if err != nil {
				t.Fatalf("read formula after upgrade to %s: %v", ver, err)
			}
			if want := mustRender(t, ver, sums); string(got) != want {
				t.Fatalf("formula mismatch after upgrade to %s", ver)
			}
		}
	})

	t.Run("same version 0.2.0 to 0.2.0 is idempotent", func(t *testing.T) {
		dir := t.TempDir()
		formulaOut := filepath.Join(dir, "Formula", "ssh-approval.rb")
		if err := os.MkdirAll(filepath.Dir(formulaOut), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		want := mustRender(t, "v0.2.0", sums)
		if err := os.WriteFile(formulaOut, []byte(want), 0o644); err != nil {
			t.Fatalf("seed formula: %v", err)
		}

		sumsPath := writeChecksums(t, dir, "0.2.0", sums)
		var stdout, stderr bytes.Buffer
		code := run([]string{
			"--version", "v0.2.0",
			"--repo", "takboo/ssh-approval",
			"--checksums", sumsPath,
			"--formula-out", formulaOut,
		}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("same-version run returned %d, stderr=%s", code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "rendered formula:") {
			t.Errorf("stdout = %q, want rendered formula notice", stdout.String())
		}
		got, err := os.ReadFile(formulaOut)
		if err != nil {
			t.Fatalf("read formula: %v", err)
		}
		if string(got) != want {
			t.Fatalf("same-version formula content changed:\ngot:\n%s\nwant:\n%s", string(got), want)
		}
	})

	t.Run("downgrade leaves existing formula untouched and exits 0", func(t *testing.T) {
		cases := []struct {
			name      string
			existing  string
			candidate string
		}{
			{name: "0.2.0 to 0.1.0", existing: "v0.2.0", candidate: "v0.1.0"},
			{name: "0.10.0 to 0.2.0 numeric semver", existing: "v0.10.0", candidate: "v0.2.0"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				dir := t.TempDir()
				formulaOut := filepath.Join(dir, "Formula", "ssh-approval.rb")
				if err := os.MkdirAll(filepath.Dir(formulaOut), 0o755); err != nil {
					t.Fatalf("mkdir: %v", err)
				}
				// Include a trailing sentinel comment to verify exact bytes remain untouched.
				existingContent := mustRender(t, tc.existing, sums) + "# preserved-bytes\n"
				if err := os.WriteFile(formulaOut, []byte(existingContent), 0o644); err != nil {
					t.Fatalf("seed formula: %v", err)
				}

				candNoV := strings.TrimPrefix(tc.candidate, "v")
				existNoV := strings.TrimPrefix(tc.existing, "v")
				sumsPath := writeChecksums(t, dir, candNoV, sums)

				var stdout, stderr bytes.Buffer
				code := run([]string{
					"--version", tc.candidate,
					"--repo", "takboo/ssh-approval",
					"--checksums", sumsPath,
					"--formula-out", formulaOut,
				}, &stdout, &stderr)
				if code != 0 {
					t.Fatalf("downgrade run returned %d, stderr=%s", code, stderr.String())
				}
				wantMsg := "skipping formula update: existing version " + existNoV + " is newer than " + candNoV
				if !strings.Contains(stdout.String(), wantMsg) {
					t.Errorf("stdout = %q, want substring %q", stdout.String(), wantMsg)
				}
				got, err := os.ReadFile(formulaOut)
				if err != nil {
					t.Fatalf("read formula: %v", err)
				}
				if string(got) != existingContent {
					t.Fatalf("existing formula was modified on downgrade!\ngot:\n%s\nwant:\n%s", string(got), existingContent)
				}
			})
		}
	})

	t.Run("corrupt or unparseable existing formula fails closed without overwriting", func(t *testing.T) {
		corruptCases := []struct {
			name    string
			content string
		}{
			{
				name:    "missing version line",
				content: "class SshApproval < Formula\n  license \"MIT\"\nend\n",
			},
			{
				name:    "duplicate version lines",
				content: "class SshApproval < Formula\n  version \"0.1.0\"\n  version \"0.2.0\"\nend\n",
			},
			{
				name:    "prerelease existing version",
				content: "class SshApproval < Formula\n  version \"0.2.0-rc.1\"\nend\n",
			},
			{
				name:    "non-semver existing version",
				content: "class SshApproval < Formula\n  version \"latest\"\nend\n",
			},
			{
				name:    "canonical plus commented version statement",
				content: "class SshApproval < Formula\n  version \"0.1.0\"\n  version \"0.10.0\" # current version\nend\n",
			},
			{
				name:    "single-quoted version statement",
				content: "class SshApproval < Formula\n  version '0.10.0'\nend\n",
			},
			{
				name:    "parenthesized version statement",
				content: "class SshApproval < Formula\n  version(\"0.10.0\")\nend\n",
			},
			{
				name:    "assignment version statement",
				content: "class SshApproval < Formula\n  version = \"0.10.0\"\nend\n",
			},
			{
				name:    "canonical plus double-quoted version without space",
				content: "class SshApproval < Formula\n  version \"0.1.0\"\n  version\"0.10.0\"\nend\n",
			},
			{
				name:    "canonical plus single-quoted version without space",
				content: "class SshApproval < Formula\n  version \"0.1.0\"\n  version'0.10.0'\nend\n",
			},
		}
		for _, tc := range corruptCases {
			t.Run(tc.name, func(t *testing.T) {
				dir := t.TempDir()
				formulaOut := filepath.Join(dir, "Formula", "ssh-approval.rb")
				if err := os.MkdirAll(filepath.Dir(formulaOut), 0o755); err != nil {
					t.Fatalf("mkdir: %v", err)
				}
				if err := os.WriteFile(formulaOut, []byte(tc.content), 0o644); err != nil {
					t.Fatalf("seed corrupt formula: %v", err)
				}

				sumsPath := writeChecksums(t, dir, "0.3.0", sums)
				var stdout, stderr bytes.Buffer
				code := run([]string{
					"--version", "v0.3.0",
					"--repo", "takboo/ssh-approval",
					"--checksums", sumsPath,
					"--formula-out", formulaOut,
				}, &stdout, &stderr)
				if code != 1 {
					t.Fatalf("corrupt formula (%s) returned %d, want 1 (stdout=%q stderr=%q)", tc.name, code, stdout.String(), stderr.String())
				}
				got, err := os.ReadFile(formulaOut)
				if err != nil {
					t.Fatalf("read formula: %v", err)
				}
				if string(got) != tc.content {
					t.Fatalf("corrupt existing formula was overwritten!\ngot:\n%s\nwant:\n%s", string(got), tc.content)
				}
			})
		}
	})

	t.Run("symlinks fail closed without replacing link", func(t *testing.T) {
		t.Run("live symlink to regular formula", func(t *testing.T) {
			dir := t.TempDir()
			formulaDir := filepath.Join(dir, "Formula")
			if err := os.MkdirAll(formulaDir, 0o755); err != nil {
				t.Fatalf("mkdir: %v", err)
			}
			targetPath := filepath.Join(dir, "real-formula.rb")
			targetContent := mustRender(t, "v0.1.0", sums) + "# target-sentinel\n"
			if err := os.WriteFile(targetPath, []byte(targetContent), 0o644); err != nil {
				t.Fatalf("write target formula: %v", err)
			}
			formulaOut := filepath.Join(formulaDir, "ssh-approval.rb")
			if err := os.Symlink(targetPath, formulaOut); err != nil {
				t.Fatalf("symlink: %v", err)
			}

			if _, exists, err := readExistingFormula(formulaOut); err == nil || exists {
				t.Fatalf("readExistingFormula(live symlink) = (exists=%v, err=%v), want error", exists, err)
			}
			if err := writeFileAtomic(formulaOut, []byte("should not write"), 0o644); err == nil {
				t.Fatal("writeFileAtomic(live symlink) succeeded, want error")
			}

			sumsPath := writeChecksums(t, dir, "0.2.0", sums)
			var stdout, stderr bytes.Buffer
			code := run([]string{
				"--version", "v0.2.0",
				"--repo", "takboo/ssh-approval",
				"--checksums", sumsPath,
				"--formula-out", formulaOut,
			}, &stdout, &stderr)
			if code != 1 {
				t.Fatalf("live symlink returned %d, want 1 (stdout=%q stderr=%q)", code, stdout.String(), stderr.String())
			}

			info, err := os.Lstat(formulaOut)
			if err != nil {
				t.Fatalf("lstat formulaOut: %v", err)
			}
			if info.Mode()&os.ModeSymlink == 0 {
				t.Fatalf("live symlink was replaced with mode %v", info.Mode())
			}
			linkDest, err := os.Readlink(formulaOut)
			if err != nil {
				t.Fatalf("readlink: %v", err)
			}
			if linkDest != targetPath {
				t.Fatalf("symlink target changed to %q, want %q", linkDest, targetPath)
			}
			gotTarget, err := os.ReadFile(targetPath)
			if err != nil {
				t.Fatalf("read target: %v", err)
			}
			if string(gotTarget) != targetContent {
				t.Fatalf("symlink target content was modified")
			}
		})

		t.Run("dangling symlink to nonexistent target", func(t *testing.T) {
			dir := t.TempDir()
			formulaDir := filepath.Join(dir, "Formula")
			if err := os.MkdirAll(formulaDir, 0o755); err != nil {
				t.Fatalf("mkdir: %v", err)
			}
			missingTarget := filepath.Join(dir, "does-not-exist.rb")
			formulaOut := filepath.Join(formulaDir, "ssh-approval.rb")
			if err := os.Symlink(missingTarget, formulaOut); err != nil {
				t.Fatalf("symlink: %v", err)
			}

			if _, exists, err := readExistingFormula(formulaOut); err == nil || exists {
				t.Fatalf("readExistingFormula(dangling symlink) = (exists=%v, err=%v), want error", exists, err)
			}
			if err := writeFileAtomic(formulaOut, []byte("should not write"), 0o644); err == nil {
				t.Fatal("writeFileAtomic(dangling symlink) succeeded, want error")
			}

			sumsPath := writeChecksums(t, dir, "0.2.0", sums)
			var stdout, stderr bytes.Buffer
			code := run([]string{
				"--version", "v0.2.0",
				"--repo", "takboo/ssh-approval",
				"--checksums", sumsPath,
				"--formula-out", formulaOut,
			}, &stdout, &stderr)
			if code != 1 {
				t.Fatalf("dangling symlink returned %d, want 1 (stdout=%q stderr=%q)", code, stdout.String(), stderr.String())
			}

			info, err := os.Lstat(formulaOut)
			if err != nil {
				t.Fatalf("lstat formulaOut: %v", err)
			}
			if info.Mode()&os.ModeSymlink == 0 {
				t.Fatalf("dangling symlink was replaced with mode %v", info.Mode())
			}
			linkDest, err := os.Readlink(formulaOut)
			if err != nil {
				t.Fatalf("readlink: %v", err)
			}
			if linkDest != missingTarget {
				t.Fatalf("dangling symlink target changed to %q, want %q", linkDest, missingTarget)
			}
			if _, err := os.Lstat(missingTarget); !os.IsNotExist(err) {
				t.Fatalf("missing symlink target unexpectedly exists or errored: %v", err)
			}
		})
	})
}
