package approval

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
	"unicode"
)

type StatusOptions struct {
	TaskID   string
	StateDir string
}

// TaskStatus is the sanitized, read-only status view of a task.
// Internal paths and secrets (TokenSHA256, AgentSock, ForwardedSock,
// DefaultAuthSock, SSHConfig) are intentionally omitted.
type TaskStatus struct {
	TaskID           string    `json:"task_id"`
	Via              string    `json:"via"`
	Host             string    `json:"host"`
	State            string    `json:"state"`
	Available        bool      `json:"available"`
	RemainingSeconds int64     `json:"remaining_seconds"`
	Remaining        string    `json:"remaining"`
	CreatedAt        time.Time `json:"created_at"`
	ExpiresAt        time.Time `json:"expires_at"`
	Reason           string    `json:"reason,omitempty"`
}

// Status inspects a task's metadata, remaining hard TTL, and live availability
// without modifying state.json or extending ExpiresAt.
//
// If the task exists and state.json is valid/owned, Status returns a populated
// TaskStatus with Available=true or Available=false (with Reason set) and a nil
// error. Non-existent/closed tasks, invalid task IDs, context cancellation, and
// ownership/symlink/FIFO/integrity failures return a non-nil error.
func Status(ctx context.Context, opts StatusOptions) (TaskStatus, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return TaskStatus{}, err
	}
	if err := ValidateTaskID(opts.TaskID); err != nil {
		return TaskStatus{}, err
	}

	stateDir := ResolveStateDir(opts.StateDir)
	if err := VerifyOwnedDir(stateDir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return TaskStatus{}, fmt.Errorf("task %s is closed or does not exist", opts.TaskID)
		}
		return TaskStatus{}, errors.New("state directory failed ownership or safety check")
	}

	taskDir, err := VerifyOwnedTaskDir(stateDir, opts.TaskID)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return TaskStatus{}, fmt.Errorf("task %s is closed or does not exist", opts.TaskID)
		}
		return TaskStatus{}, fmt.Errorf("task %s directory failed ownership or safety check", opts.TaskID)
	}

	state, err := ReadState(taskDir, opts.TaskID)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return TaskStatus{}, fmt.Errorf("task %s is closed or does not exist", opts.TaskID)
		}
		return TaskStatus{}, fmt.Errorf("task %s state file is unreadable or invalid", opts.TaskID)
	}
	if err := validateTaskStateForStatus(state); err != nil {
		return TaskStatus{}, fmt.Errorf("task %s state is invalid or unsupported", opts.TaskID)
	}

	now := time.Now().UTC()
	status := TaskStatus{
		TaskID:    state.TaskID,
		Via:       sanitizeControlChars(state.Via),
		Host:      sanitizeControlChars(state.Host),
		State:     sanitizeControlChars(state.Status),
		CreatedAt: state.CreatedAt.UTC(),
		ExpiresAt: state.ExpiresAt.UTC(),
	}

	reason, err := checkTaskAvailability(ctx, taskDir, state, now)
	if err != nil && ctx.Err() != nil && reason == "" {
		return TaskStatus{}, ctx.Err()
	}

	postNow := time.Now().UTC()
	remaining := remainingTTL(state.ExpiresAt, postNow)
	status.RemainingSeconds = int64(remaining / time.Second)
	status.Remaining = remaining.String()

	if err != nil {
		status.Available = false
		status.Reason = sanitizeControlChars(reason)
		if reason == "task expired" || reason == "task has expired" {
			status.Remaining = "0s"
			status.RemainingSeconds = 0
		}
		return status, nil
	}

	if !postNow.Before(state.ExpiresAt) {
		status.Available = false
		status.Reason = "task has expired"
		status.Remaining = "0s"
		status.RemainingSeconds = 0
		return status, nil
	}
	status.Available = true
	return status, nil
}

func remainingTTL(expiresAt, now time.Time) time.Duration {
	rem := expiresAt.Sub(now).Truncate(time.Second)
	if rem < 0 {
		return 0
	}
	return rem
}

func validateTaskStateForStatus(state *TaskState) error {
	if state == nil {
		return errors.New("missing task state")
	}
	if state.Version != StateVersion {
		return errors.New("unsupported state version")
	}
	if state.Status != StatusPending && state.Status != StatusReady {
		return errors.New("unsupported task status")
	}
	if err := ValidateAlias("via", state.Via); err != nil {
		return err
	}
	if err := ValidateAlias("host", state.Host); err != nil {
		return err
	}
	if state.CreatedAt.IsZero() || state.ExpiresAt.IsZero() || !state.ExpiresAt.After(state.CreatedAt) {
		return errors.New("invalid task timestamps")
	}
	return nil
}

func sanitizeControlChars(s string) string {
	if !strings.ContainsFunc(s, unicode.IsControl) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 8)
	for _, r := range s {
		if unicode.IsControl(r) {
			switch r {
			case '\n':
				b.WriteString(`\n`)
			case '\r':
				b.WriteString(`\r`)
			case '\t':
				b.WriteString(`\t`)
			default:
				fmt.Fprintf(&b, `\x%02x`, r)
			}
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
