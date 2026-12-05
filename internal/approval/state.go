package approval

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// DefaultStateDir returns a short UID-scoped directory under /tmp to stay well
// within macOS's 104-byte Unix domain socket sun_path limit.
func DefaultStateDir() string {
	return filepath.Join("/tmp", fmt.Sprintf("ssh-approval-%d", os.Geteuid()))
}

func ResolveStateDir(stateDir string) string {
	if stateDir != "" {
		return stateDir
	}
	return DefaultStateDir()
}

// trimTrailingDirLookup strips trailing path separators and "/." components so
// O_NOFOLLOW checks the directory entry itself without collapsing ".." or
// intermediate path segments before kernel lookup.
func trimTrailingDirLookup(dir string) string {
	p := dir
	for {
		switch {
		case len(p) > 1 && strings.HasSuffix(p, "/"):
			p = p[:len(p)-1]
		case p == "/.":
			return "/"
		case len(p) > 2 && strings.HasSuffix(p, "/."):
			p = p[:len(p)-2]
		default:
			return p
		}
	}
}

// hasDotDotSegment reports whether any '/'-separated segment of dir is "..".
func hasDotDotSegment(dir string) bool {
	for _, seg := range strings.Split(dir, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func openVerifiedDirFD(dir string) (*os.File, os.FileInfo, error) {
	if dir == "" {
		return nil, nil, errors.New("directory path is empty")
	}
	if hasDotDotSegment(dir) {
		return nil, nil, fmt.Errorf("refusing directory path %q containing '..'", dir)
	}
	target := trimTrailingDirLookup(dir)
	f, err := os.OpenFile(target, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, nil, fmt.Errorf("refusing symlink directory %q", target)
		}
		if errors.Is(err, syscall.ENOTDIR) {
			return nil, nil, fmt.Errorf("path %q is not a directory", target)
		}
		return nil, nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || !fi.IsDir() {
		_ = f.Close()
		return nil, nil, fmt.Errorf("path %q is not a directory", target)
	}
	if st.Uid != uint32(os.Geteuid()) {
		_ = f.Close()
		return nil, nil, fmt.Errorf("directory %q is owned by uid %d, expected %d", target, st.Uid, os.Geteuid())
	}
	return f, fi, nil
}

// VerifyOwnedDir opens dir with O_DIRECTORY|O_NOFOLLOW and verifies via fstat
// that it is owned by the current effective UID and not group/world-writable.
func VerifyOwnedDir(dir string) error {
	f, fi, err := openVerifiedDirFD(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("directory %q has unsafe permissions %04o", trimTrailingDirLookup(dir), fi.Mode().Perm())
	}
	return nil
}

// EnsureStateDir creates dir (0700) if missing and verifies ownership via an
// O_DIRECTORY|O_NOFOLLOW file descriptor before any chmod.
func EnsureStateDir(dir string) error {
	if dir == "" {
		return errors.New("state directory is empty")
	}
	dir = trimTrailingDirLookup(dir)
	err := VerifyOwnedDir(dir)
	if err == nil {
		return nil
	}
	if !os.IsNotExist(err) {
		return err
	}
	if mkErr := os.MkdirAll(dir, 0o700); mkErr != nil {
		return fmt.Errorf("create state directory %q: %w", dir, mkErr)
	}
	f, fi, err := openVerifiedDirFD(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	if fi.Mode().Perm() != 0o700 {
		if chErr := f.Chmod(0o700); chErr != nil {
			return fmt.Errorf("chmod state directory %q: %w", dir, chErr)
		}
	}
	return nil
}

// VerifyOwnedTaskDir validates taskID, stateDir, and <stateDir>/<taskID>.
func VerifyOwnedTaskDir(stateDir, taskID string) (string, error) {
	if err := ValidateTaskID(taskID); err != nil {
		return "", err
	}
	if err := VerifyOwnedDir(stateDir); err != nil {
		return "", err
	}
	taskDir := filepath.Join(stateDir, taskID)
	if err := VerifyOwnedDir(taskDir); err != nil {
		return "", err
	}
	return taskDir, nil
}

func CreateOwnedTaskDir(stateDir, taskID string) (string, error) {
	if err := ValidateTaskID(taskID); err != nil {
		return "", err
	}
	if err := EnsureStateDir(stateDir); err != nil {
		return "", err
	}
	taskDir := filepath.Join(stateDir, taskID)
	if err := os.Mkdir(taskDir, 0o700); err != nil {
		return "", fmt.Errorf("create task directory: %w", err)
	}
	if err := VerifyOwnedDir(taskDir); err != nil {
		return "", err
	}
	return taskDir, nil
}

func WriteStateAtomic(taskDir string, state *TaskState) error {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Errorf("generate temp state filename: %w", err)
	}
	return writeStateAtomicWithTmpName(taskDir, StateTmpPrefix+hex.EncodeToString(b[:]), state)
}

func writeStateAtomicWithTmpName(taskDir, tmpName string, state *TaskState) error {
	if err := VerifyOwnedDir(taskDir); err != nil {
		return err
	}
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal task state: %w", err)
	}
	data = append(data, '\n')

	tmpPath := filepath.Join(taskDir, tmpName)
	f, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return fmt.Errorf("create temp state file: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("write temp state file: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("sync temp state file: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close temp state file: %w", err)
	}
	if err := os.Rename(tmpPath, filepath.Join(taskDir, StateFileName)); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("commit state file: %w", err)
	}
	return nil
}

func ReadState(taskDir, taskID string) (*TaskState, error) {
	if err := VerifyOwnedDir(taskDir); err != nil {
		return nil, err
	}
	statePath := filepath.Join(taskDir, StateFileName)
	fiLink, err := os.Lstat(statePath)
	if err != nil {
		return nil, err
	}
	if fiLink.Mode()&os.ModeSymlink != 0 || !fiLink.Mode().IsRegular() {
		return nil, fmt.Errorf("state file for %s is not a regular file", taskID)
	}

	// O_NONBLOCK ensures a FIFO planted at state.json never blocks open().
	f, err := os.OpenFile(statePath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("state file for %s is not a regular file", taskID)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) {
		return nil, fmt.Errorf("state file for %s has unexpected owner", taskID)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("state file for %s has unsafe permissions %04o", taskID, fi.Mode().Perm())
	}
	data, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		return nil, err
	}
	var state TaskState
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, fmt.Errorf("parse task state: %w", err)
	}
	if state.TaskID != taskID {
		return nil, fmt.Errorf("state file task ID %q does not match %q", state.TaskID, taskID)
	}
	return &state, nil
}

func isKnownTaskEntry(name string) bool {
	switch name {
	case StateFileName, StateTmpFileName, ControlSockName, ReadySockName, AgentSockName:
		return true
	default:
		return stateTmpRe.MatchString(name)
	}
}

// RemoveOwnedTaskDir verifies ownership of stateDir, taskDir, and every entry
// inside taskDir before deleting. If anything is unexpected or ambiguous, it
// preserves the scene untouched and returns an error.
func RemoveOwnedTaskDir(stateDir, taskID string) error {
	taskDir, err := VerifyOwnedTaskDir(stateDir, taskID)
	if err != nil {
		return err
	}
	entries, err := os.ReadDir(taskDir)
	if err != nil {
		return err
	}
	euid := uint32(os.Geteuid())
	for _, entry := range entries {
		name := entry.Name()
		if !isKnownTaskEntry(name) {
			return fmt.Errorf("refusing cleanup of %q: unexpected entry %q", taskDir, name)
		}
		fi, err := os.Lstat(filepath.Join(taskDir, name))
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 || fi.IsDir() || !(fi.Mode().IsRegular() || fi.Mode()&os.ModeSocket != 0) {
			return fmt.Errorf("refusing cleanup of %q: unsafe entry %q", taskDir, name)
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != euid {
			return fmt.Errorf("refusing cleanup of %q: entry %q not owned by current user", taskDir, name)
		}
	}
	for _, entry := range entries {
		if err := os.Remove(filepath.Join(taskDir, entry.Name())); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	if err := os.Remove(taskDir); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
