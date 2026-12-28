package inspect

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"time"
)

type StagedOptions struct {
	RepoDir  string
	MaxBytes int64
	Timeout  time.Duration
	SkipPath func(string) bool
}

// RunStaged inspects only added lines in the Git index, remapping findings back
// to repository-relative paths and exact staged line numbers.
func RunStaged(ctx context.Context, opts StagedOptions, scanner Scanner, yield func(Result) error) (Summary, error) {
	summary := Summary{Complete: true, Skipped: make(map[string]int)}
	if !normalizeScanOptions(&opts.MaxBytes, &opts.Timeout, &opts.RepoDir) {
		return summary, errors.New("invalid staged scan limits")
	}
	if scanner == nil {
		return summary, errors.New("invalid staged scanner")
	}
	if yield == nil {
		return summary, errors.New("invalid staged result handler")
	}
	consume := func(r Result) error {
		return recordResult(&summary, r, yield)
	}
	if err := ctx.Err(); err != nil {
		if yieldErr := consume(cancelledResult(err)); yieldErr != nil {
			return summary, yieldErr
		}
		return summary, nil
	}
	top, err := stagedTopLevel(ctx, opts.RepoDir)
	if err != nil {
		return summary, err
	}
	p := &diffParser{
		maxBytes: opts.MaxBytes,
		skipPath: opts.SkipPath,
		emit: func(f *diffFile) error {
			path := f.path
			if path == "" {
				path = "unknown"
			}
			input := Input{Source: "file", Path: &path}
			switch {
			case f.skip:
				return consume(Result{Input: input, Skipped: "default-excluded"})
			case f.binary:
				return consume(Result{Input: input, Skipped: "binary"})
			case f.overCap:
				return consume(Result{Input: input, Error: "over-cap"})
			case !f.hasLines():
				return nil
			}
			chunks, _, ok := diffPayloads(f)
			if !ok {
				return consume(Result{Input: input, Skipped: "binary"})
			}
			return consume(scanDiffChunks(ctx, opts.Timeout, scanner, input, chunks))
		},
	}
	args := []string{"diff", "--cached", "--text", "--unified=0", "--no-color", "--no-ext-diff", "--no-textconv", "--diff-filter=ACMR"}
	err = streamGitDiff(ctx, top, args, "staged changes", p)
	if err != nil {
		if errors.Is(err, errInspectFindingLimit) {
			return summary, nil
		}
		if ctx.Err() != nil && errors.Is(err, ctx.Err()) {
			if yieldErr := consume(cancelledResult(err)); yieldErr != nil {
				return summary, yieldErr
			}
			return summary, nil
		}
		return summary, err
	}
	if ctx.Err() != nil {
		if yieldErr := consume(cancelledResult(ctx.Err())); yieldErr != nil {
			return summary, yieldErr
		}
	}
	return summary, nil
}

func stagedTopLevel(ctx context.Context, repoDir string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", "-C", repoDir, "rev-parse", "--show-toplevel")
	out, err := cmd.Output()
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if errors.Is(err, exec.ErrNotFound) {
			return "", errors.New("git executable not found")
		}
		return "", errors.New("not a git repository")
	}
	top := strings.TrimSpace(string(out))
	if top == "" {
		return "", errors.New("not a git repository")
	}
	return top, nil
}
