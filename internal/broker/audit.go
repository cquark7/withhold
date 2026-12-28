package broker

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"

	"github.com/cquark7/withhold/internal/localstate"
)

// AuditLog appends value-free broker events as JSON lines to a private file.
type AuditLog struct {
	mu     sync.Mutex
	file   *os.File
	closed bool
	err    error
}

// OpenAuditLog opens or creates a private append-only JSONL audit log.
func OpenAuditLog(path string) (*AuditLog, error) {
	if path == "" {
		return nil, errors.New("broker: audit log path must not be empty")
	}
	if err := localstate.Regular(path); err != nil {
		return nil, err
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return nil, err
		}
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return nil, err
	}
	if err := localstate.Protect(path); err != nil {
		_ = file.Close()
		return nil, err
	}
	return &AuditLog{file: file}, nil
}

// Record writes one compact JSON line for the event.
func (l *AuditLog) Record(ev Event) {
	if l == nil {
		return
	}
	line, err := json.Marshal(ev)
	l.mu.Lock()
	defer l.mu.Unlock()
	if err != nil {
		l.recordErr(err)
		return
	}
	if l.closed || l.file == nil {
		l.recordErr(errors.New("broker: audit log is closed"))
		return
	}
	line = append(line, '\n')
	if _, err := l.file.Write(line); err != nil {
		l.recordErr(err)
	}
}

func (l *AuditLog) recordErr(err error) {
	if l.err == nil {
		l.err = err
	}
}

// Close closes the underlying audit log file and reports any prior write error.
// It is idempotent.
func (l *AuditLog) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return l.err
	}
	l.closed = true
	if l.file != nil {
		if err := l.file.Close(); err != nil && l.err == nil {
			l.err = err
		}
		l.file = nil
	}
	return l.err
}
