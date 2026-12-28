package inspect

import (
	"context"
	"errors"
	"sync/atomic"

	"github.com/cquark7/withhold/internal/detector"
)

var errLocalScannerClosed = errors.New("local scanner is closed")

// LocalScanner runs inspection in-process using one immutable, concurrency-safe
// detector shared across concurrent callers.
type LocalScanner struct {
	detector *detector.Detector
	closed   atomic.Bool
}

// NewLocalScanner validates the confidence threshold and detector self-test up front.
func NewLocalScanner(confidence string) (*LocalScanner, error) {
	d, err := detector.NewInspection(confidence)
	if err != nil {
		return nil, err
	}
	return &LocalScanner{detector: d}, nil
}

func (s *LocalScanner) Inspect(ctx context.Context, data []byte) ([]detector.TextFinding, error) {
	if s.closed.Load() {
		return nil, errLocalScannerClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	findings, err := s.detector.Inspect(ctx, string(data))
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	if err != nil {
		return nil, err
	}
	return findings, nil
}

func (s *LocalScanner) Close() error {
	s.closed.Store(true)
	return nil
}
