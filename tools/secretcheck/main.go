// Command secretcheck scans actual Git blobs without writing their contents to disk.
package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
)

var privateName = regexp.MustCompile(`^(\.env|authorized_keys|known_hosts(\.old)?|ssh_config|acceptance\.json|id_(rsa|dsa|ecdsa|ed25519|xmss)(_sk)?|(config\.local|machines)\.(json|toml|ya?ml))$|\.(pem|key|p8|p12|pfx|log)$`)
var objectID = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)

func privatePath(path string) bool {
	parts := strings.Split(strings.ToLower(path), "/")
	for _, dir := range parts[:len(parts)-1] {
		switch dir {
		case ".local", ".ssh", ".private", "private", "secrets", "credentials", "local-config", "acceptance-logs", "evidence", "logs":
			return true
		}
	}
	name := parts[len(parts)-1]
	return privateName.MatchString(name) || (strings.HasPrefix(name, ".env.") && name != ".env.example")
}

func git(input []byte, args ...string) ([]byte, error) {
	cmd := exec.Command("git", args...)
	cmd.Stdin = bytes.NewReader(input)
	out, err := cmd.Output()
	if err != nil {
		// Both diff --check and other Git diagnostics can include secret material.
		return nil, fmt.Errorf("git %s failed; verify the checkout and available history", args[0])
	}
	return out, nil
}

type scanner struct {
	executable string
	seen       map[string]bool
}

func (s *scanner) blob(path, mode, id string) error {
	if privatePath(path) {
		return fmt.Errorf("private path cannot be tracked: %+q", path)
	}
	if mode == "160000" || s.seen[id] { // A gitlink identifies a commit in another repository.
		return nil
	}
	content, err := git(nil, "cat-file", "blob", id)
	if err != nil {
		return err
	}
	cmd := exec.Command(s.executable, "stdin", "--redact", "--no-banner", "--log-level", "error", "--ignore-gitleaks-allow")
	cmd.Stdin = bytes.NewReader(content)
	// Discard both output streams. Only the filename is safe to report.
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("gitleaks rejected %+q: %w", path, err)
	}
	s.seen[id] = true
	return nil
}

func (s *scanner) index() error {
	if _, err := git(nil, "diff", "--cached", "--check"); err != nil {
		return errors.New("staged whitespace or conflict marker; inspect git diff --cached --check locally")
	}
	data, err := git(nil, "ls-files", "--stage", "-z")
	if err != nil {
		return err
	}
	for record := range strings.SplitSeq(string(data), "\x00") {
		if record == "" {
			continue
		}
		meta, path, ok := strings.Cut(record, "\t")
		fields := strings.Fields(meta)
		if !ok || len(fields) != 3 || fields[2] != "0" {
			return errors.New("invalid or conflicted index")
		}
		if err := s.blob(path, fields[0], fields[1]); err != nil {
			return err
		}
	}
	return nil
}

func (s *scanner) history(revision string) error {
	shallow, err := git(nil, "rev-parse", "--is-shallow-repository")
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(shallow)) == "true" {
		return errors.New("complete history required; fetch the full repository")
	}
	commits, err := git(nil, "rev-list", revision, "--")
	if err != nil {
		return err
	}
	// Scan merge resolutions that differ from all parents. Parent commits in
	// the requested range appear independently in rev-list.
	data, err := git(commits, "diff-tree", "--stdin", "--root", "-r", "-c", "--raw", "--no-abbrev", "--no-commit-id", "--no-renames", "-z")
	if err != nil {
		return err
	}
	records := strings.Split(string(data), "\x00")
	if len(records)%2 != 1 || records[len(records)-1] != "" {
		return errors.New("incomplete diff-tree output")
	}
	for i := 0; i+1 < len(records); i += 2 {
		meta, path := records[i], records[i+1]
		parents := len(meta) - len(strings.TrimLeft(meta, ":"))
		fields := strings.Fields(meta)
		// Raw format: parent modes, resulting mode, parent IDs, resulting ID, status.
		if parents < 1 || len(fields) != 2*parents+3 {
			return errors.New("invalid diff-tree record")
		}
		mode, id := fields[parents], fields[len(fields)-2]
		if mode != "000000" {
			if err := s.blob(path, mode, id); err != nil {
				return err
			}
		}
	}
	return nil
}

func commit(id string) (string, error) {
	out, err := git(nil, "rev-parse", "--verify", id+"^{commit}")
	return strings.TrimSpace(string(out)), err
}

func (s *scanner) push() error {
	lines := bufio.NewScanner(os.Stdin)
	for lines.Scan() {
		ref := strings.Fields(lines.Text())
		if len(ref) != 4 || !objectID.MatchString(ref[1]) || !objectID.MatchString(ref[3]) {
			return errors.New("invalid pre-push input from Git")
		}
		if strings.Trim(ref[1], "0") == "" { // Deleting a ref publishes no commits.
			continue
		}
		revision, err := commit(ref[1])
		if err != nil {
			return err
		}
		if strings.Trim(ref[3], "0") != "" {
			old, err := commit(ref[3])
			if err != nil {
				return err
			}
			revision = old + ".." + revision
		}
		if err := s.history(revision); err != nil {
			return err
		}
	}
	return lines.Err()
}

func run() error {
	if len(os.Args) != 3 {
		return errors.New("usage: scripts/check-secrets {index|ci|push}")
	}
	if _, err := exec.LookPath(os.Args[1]); err != nil {
		return errors.New("gitleaks unavailable; run mise install")
	}
	s := scanner{executable: os.Args[1], seen: make(map[string]bool)}
	switch os.Args[2] {
	case "index":
		return s.index()
	case "ci":
		if err := s.index(); err != nil {
			return err
		}
		return s.history("--all")
	case "push":
		return s.push()
	default:
		return errors.New("usage: scripts/check-secrets {index|ci|push}")
	}
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "secret check blocked:", err)
		os.Exit(1)
	}
}
