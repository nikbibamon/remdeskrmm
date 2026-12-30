// Package auditlog stores a tamper-evident, hash-chained JSONL audit trail.
// It detects edits or reordering of existing lines, but it is not an external
// anchor: an attacker who can rewrite the whole file and its verifier state
// can still forge a new consistent chain. Checkpoints must be anchored later.
package auditlog

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

const (
	genesisHash = "0000000000000000000000000000000000000000000000000000000000000000"
	maxDetail   = 256
)

// Entry is one line in the audit log. Hash covers every preceding field and
// PrevHash, so any edit breaks the chain from that line onward.
type Entry struct {
	Seq       uint64 `json:"seq"`
	Timestamp string `json:"timestamp"`
	Actor     string `json:"actor"`
	Action    string `json:"action"`
	NodeID    string `json:"node_id,omitempty"`
	Detail    string `json:"detail,omitempty"`
	PrevHash  string `json:"prev_hash"`
	Hash      string `json:"hash"`
}

// Logger appends entries under a mutex and fsyncs each line.
type Logger struct {
	mu   sync.Mutex
	path string
	file *os.File
	seq  uint64
	prev string
}

// Open verifies any existing audit file and opens it for append. A broken
// chain fails closed instead of being extended.
func Open(path string) (*Logger, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("audit path is required")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create audit dir: %w", err)
	}
	var seq uint64
	prev := genesisHash
	if _, err := os.Stat(path); err == nil {
		entries, err := scan(path)
		if err != nil {
			return nil, err
		}
		if len(entries) > 0 {
			last := entries[len(entries)-1]
			seq = last.Seq
			prev = last.Hash
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open audit log: %w", err)
	}
	return &Logger{path: path, file: file, seq: seq, prev: prev}, nil
}

// Append writes one entry with the given timestamp and returns after Sync.
func (l *Logger) Append(timestamp, actor, action, nodeID, detail string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return errors.New("audit log is closed")
	}
	entry := Entry{
		Seq:       l.seq + 1,
		Timestamp: timestamp,
		Actor:     actor,
		Action:    action,
		NodeID:    nodeID,
		Detail:    truncate(detail),
		PrevHash:  l.prev,
	}
	entry.Hash = entryHash(entry)
	line, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	if _, err := l.file.Write(append(line, '\n')); err != nil {
		return fmt.Errorf("write audit log: %w", err)
	}
	l.seq = entry.Seq
	l.prev = entry.Hash
	if err := l.file.Sync(); err != nil {
		return fmt.Errorf("sync audit log: %w", err)
	}
	return nil
}

// Close closes the underlying file.
func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return nil
	}
	err := l.file.Close()
	l.file = nil
	return err
}

// Read returns up to the last limit decoded entries without re-verifying the
// chain, so an operator can inspect tampered logs.
func Read(path string, limit int) ([]Entry, error) {
	if limit <= 0 {
		limit = 100
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	entries := make([]Entry, 0)
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var entry Entry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			return nil, fmt.Errorf("audit log contains invalid JSON: %w", err)
		}
		entries = append(entries, entry)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(entries) > limit {
		entries = entries[len(entries)-limit:]
	}
	return entries, nil
}

// Verify checks sequence continuity, previous-hash linkage and each entry hash.
func Verify(path string) (int, error) {
	entries, err := scan(path)
	if err != nil {
		return 0, err
	}
	return len(entries), nil
}

func scan(path string) ([]Entry, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	entries := make([]Entry, 0)
	prev := genesisHash
	var seq uint64
	lineNo := 0
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var entry Entry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			return entries, fmt.Errorf("audit line %d: invalid JSON: %w", lineNo, err)
		}
		seq++
		if entry.Seq != seq {
			return entries, fmt.Errorf("audit line %d: seq=%d, want %d", lineNo, entry.Seq, seq)
		}
		if entry.PrevHash != prev {
			return entries, fmt.Errorf("audit line %d: prev_hash mismatch", lineNo)
		}
		if entry.Hash != entryHash(entry) {
			return entries, fmt.Errorf("audit line %d: hash mismatch", lineNo)
		}
		prev = entry.Hash
		entries = append(entries, entry)
	}
	if err := scanner.Err(); err != nil {
		return entries, err
	}
	return entries, nil
}

func entryHash(entry Entry) string {
	canonical := strings.Join([]string{
		strconv.FormatUint(entry.Seq, 10),
		entry.Timestamp,
		entry.Actor,
		entry.Action,
		entry.NodeID,
		entry.Detail,
		entry.PrevHash,
	}, "\n")
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

func truncate(value string) string {
	runes := []rune(value)
	if len(runes) <= maxDetail {
		return value
	}
	return string(runes[:maxDetail])
}
