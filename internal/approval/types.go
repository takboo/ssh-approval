package approval

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	StateVersion = 1

	DefaultTTL = 30 * time.Minute
	MaxTTL     = 30 * time.Minute

	StatusPending = "pending"
	StatusReady   = "ready"

	StateFileName    = "state.json"
	StateTmpFileName = "state.json.tmp"
	StateTmpPrefix   = "state.json.tmp."
	ControlSockName  = "c.sock"
	ReadySockName    = "r.sock"
	AgentSockName    = "a.sock"
)

var (
	aliasRe      = regexp.MustCompile(`^[A-Za-z0-9._@-]+$`)
	taskIDRe     = regexp.MustCompile(`^t-[0-9a-f]{16}$`)
	tokenRe      = regexp.MustCompile(`^[0-9a-f]{32}$`)
	remotePathRe = regexp.MustCompile(`^[A-Za-z0-9_./:@+-]+$`)
	stateTmpRe   = regexp.MustCompile(`^state\.json\.tmp\.[0-9a-f]{16}$`)
)

// TaskState is persisted as state.json (0600) inside each owned task directory.
type TaskState struct {
	Version          int       `json:"version"`
	TaskID           string    `json:"task_id"`
	Status           string    `json:"status"`
	Via              string    `json:"via"`
	Host             string    `json:"host"`
	SSHConfig        string    `json:"ssh_config,omitempty"`
	DefaultAuthSock  string    `json:"default_auth_sock,omitempty"`
	AgentSock        string    `json:"agent_sock,omitempty"`
	AgentSockDev     uint64    `json:"agent_sock_dev,omitempty"`
	AgentSockIno     uint64    `json:"agent_sock_ino,omitempty"`
	ForwardedSock    string    `json:"forwarded_sock,omitempty"`
	ForwardedSockDev uint64    `json:"forwarded_sock_dev,omitempty"`
	ForwardedSockIno uint64    `json:"forwarded_sock_ino,omitempty"`
	TokenSHA256      string    `json:"token_sha256,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
	ExpiresAt        time.Time `json:"expires_at"`
	ReceivePID       int       `json:"receive_pid,omitempty"`
}

func ValidateAlias(name, value string) error {
	if value == "" {
		return fmt.Errorf("%s is required", name)
	}
	if len(value) > 128 {
		return fmt.Errorf("%s is too long", name)
	}
	if strings.HasPrefix(value, "-") {
		return fmt.Errorf("%s must not start with '-'", name)
	}
	if !aliasRe.MatchString(value) {
		return fmt.Errorf("%s contains unsupported characters", name)
	}
	return nil
}

func ValidateTaskID(id string) error {
	if !taskIDRe.MatchString(id) {
		return fmt.Errorf("invalid task ID %q", id)
	}
	return nil
}

func ValidateToken(tok string) error {
	if !tokenRe.MatchString(tok) {
		return errors.New("invalid callback token")
	}
	return nil
}

func ValidateTTL(ttl time.Duration) error {
	if ttl < time.Second {
		return errors.New("ttl must be at least 1s")
	}
	if ttl > MaxTTL {
		return fmt.Errorf("ttl %s exceeds hard maximum of %s", ttl, MaxTTL)
	}
	return nil
}

func TTLSeconds(ttl time.Duration) int {
	sec := int(ttl / time.Second)
	if sec < 1 {
		return 1
	}
	maxSec := int(MaxTTL / time.Second)
	if sec > maxSec {
		return maxSec
	}
	return sec
}

func ValidateSafeRemotePath(name, value string) error {
	if value == "" {
		return fmt.Errorf("%s is required", name)
	}
	if len(value) > 512 {
		return fmt.Errorf("%s is too long", name)
	}
	if strings.HasPrefix(value, "-") {
		return fmt.Errorf("%s must not start with '-'", name)
	}
	if !remotePathRe.MatchString(value) {
		return fmt.Errorf("%s contains unsupported shell characters", name)
	}
	return nil
}

func GenerateTaskID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate task ID: %w", err)
	}
	return "t-" + hex.EncodeToString(b[:]), nil
}

func GenerateToken() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate callback token: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

func HashToken(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:])
}

// OriginalCommand represents the strictly validated SSH_ORIGINAL_COMMAND payload.
type OriginalCommand struct {
	TaskID string
	Token  string
	Host   string
	TTL    time.Duration
}

// ParseOriginalCommand parses "open <taskID> <token> <host> <ttlSeconds>".
func ParseOriginalCommand(raw string) (OriginalCommand, error) {
	if raw == "" {
		return OriginalCommand{}, errors.New("SSH_ORIGINAL_COMMAND is empty")
	}
	if strings.ContainsAny(raw, "\r\n\t\x00") {
		return OriginalCommand{}, errors.New("SSH_ORIGINAL_COMMAND contains control characters")
	}
	fields := strings.Split(raw, " ")
	if len(fields) != 5 || fields[0] != "open" {
		return OriginalCommand{}, errors.New("unsupported SSH_ORIGINAL_COMMAND format")
	}
	taskID, token, host, ttlStr := fields[1], fields[2], fields[3], fields[4]
	if err := ValidateTaskID(taskID); err != nil {
		return OriginalCommand{}, err
	}
	if err := ValidateToken(token); err != nil {
		return OriginalCommand{}, err
	}
	if err := ValidateAlias("host", host); err != nil {
		return OriginalCommand{}, err
	}
	ttlSec, err := strconv.Atoi(ttlStr)
	maxSec := int(MaxTTL / time.Second)
	if err != nil || ttlSec <= 0 || ttlSec > maxSec {
		return OriginalCommand{}, errors.New("invalid ttl seconds in SSH_ORIGINAL_COMMAND")
	}
	return OriginalCommand{
		TaskID: taskID,
		Token:  token,
		Host:   host,
		TTL:    time.Duration(ttlSec) * time.Second,
	}, nil
}
