package inspect

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

const maxGitMaxBytes = maxDiffMaxBytes

type GitOptions struct {
	RepoDir    string
	RevRange   string
	MaxCommits int
	MaxBytes   int64
	Timeout    time.Duration
	SkipPath   func(string) bool
}

// RunGit streams added lines across reachable Git history, remapping findings
// back to "<short-sha>:<repo-relative-path>" and exact commit-file lines.
func RunGit(ctx context.Context, opts GitOptions, scanner Scanner, yield func(Result) error) (Summary, error) {
	summary := Summary{Complete: true, Skipped: make(map[string]int)}
	fail := func(err error) (Summary, error) {
		summary.Complete = false
		return summary, err
	}
	if !normalizeScanOptions(&opts.MaxBytes, &opts.Timeout, &opts.RepoDir) || opts.MaxCommits < 0 {
		return fail(errors.New("invalid git scan limits"))
	}
	if scanner == nil {
		return fail(errors.New("invalid git scanner"))
	}
	if yield == nil {
		return fail(errors.New("invalid git result handler"))
	}
	rev := strings.TrimSpace(opts.RevRange)
	if strings.HasPrefix(rev, "-") {
		return fail(fmt.Errorf("invalid git revision range %q", rev))
	}
	historyLabel := "git history"
	if rev != "" {
		historyLabel = fmt.Sprintf("git history for --git-range %q", rev)
	}
	runCtx, cancel := context.WithCancel(ctx)
	var running sync.WaitGroup
	defer func() { cancel(); running.Wait() }()
	workers := max(1, min(runtime.GOMAXPROCS(0), maxInspectWorkers))
	budget := newByteBudget(maxRetainedBytes)
	var pending []<-chan Result
	var limitHit bool
	consume := func(r Result) error {
		err := recordResult(&summary, r, yield)
		if errors.Is(err, errInspectFindingLimit) {
			limitHit = true
			cancel()
		}
		return err
	}
	drainOne := func() error {
		r := <-pending[0]
		pending = pending[1:]
		return consume(r)
	}
	drain := func() error {
		for len(pending) > 0 {
			if err := drainOne(); err != nil {
				return err
			}
		}
		return nil
	}
	submitImmediate := func(r Result) error {
		if len(pending) == 0 {
			return consume(r)
		}
		if len(pending) == workers {
			if err := drainOne(); err != nil {
				return err
			}
		}
		ch := make(chan Result, 1)
		ch <- r
		pending = append(pending, ch)
		return nil
	}
	submitScan := func(input Input, chunks []diffChunk, totalBytes int64) error {
		if len(pending) == workers {
			if err := drainOne(); err != nil {
				return err
			}
		}
		reserved, err := budget.acquire(runCtx, totalBytes+1)
		if err != nil {
			if limitHit {
				return errInspectFindingLimit
			}
			return err
		}
		ch := make(chan Result, 1)
		pending = append(pending, ch)
		running.Go(func() {
			defer budget.release(reserved)
			ch <- scanDiffChunks(runCtx, opts.Timeout, scanner, input, chunks)
		})
		return nil
	}
	if err := ctx.Err(); err != nil {
		if yieldErr := consume(cancelledResult(err)); yieldErr != nil {
			return fail(yieldErr)
		}
		return summary, nil
	}
	top, err := stagedTopLevel(ctx, opts.RepoDir)
	if err != nil {
		return fail(err)
	}
	if rev == "" {
		hasCommits, headErr := gitHasCommits(ctx, top)
		if headErr != nil {
			if ctx.Err() != nil {
				if yieldErr := consume(cancelledResult(ctx.Err())); yieldErr != nil {
					return fail(yieldErr)
				}
				return summary, nil
			}
			return fail(headErr)
		}
		if !hasCommits {
			return summary, nil
		}
	}
	p := &diffParser{
		maxBytes: opts.MaxBytes,
		history:  true,
		skipPath: opts.SkipPath,
		emit: func(f *diffFile) error {
			input := gitInput(f)
			switch {
			case f.skip:
				return submitImmediate(Result{Input: input, Skipped: "default-excluded"})
			case f.binary:
				return submitImmediate(Result{Input: input, Skipped: "binary"})
			case f.overCap:
				return submitImmediate(Result{Input: input, Error: "over-cap"})
			case !f.hasLines():
				return nil
			}
			chunks, totalBytes, ok := diffPayloads(f)
			f.hunks = nil
			if !ok {
				return submitImmediate(Result{Input: input, Skipped: "binary"})
			}
			return submitScan(input, chunks, totalBytes)
		},
	}
	args := []string{
		"log", "-p", "--cc", "--text",
		"--no-ext-diff", "--no-textconv", "--no-color",
		"--unified=0", "--full-history", "--date-order",
		"--format=commit:%H",
	}
	if opts.MaxCommits > 0 {
		args = append(args, "-n", strconv.Itoa(opts.MaxCommits))
	}
	if rev == "" {
		rev = "HEAD"
	}
	args = append(args, rev)
	err = streamGitDiff(runCtx, top, args, historyLabel, p)
	if err == nil {
		err = drain()
	}
	if err != nil {
		if limitHit || errors.Is(err, errInspectFindingLimit) {
			return summary, nil
		}
		if ctx.Err() != nil && errors.Is(err, ctx.Err()) {
			if yieldErr := consume(cancelledResult(err)); yieldErr != nil {
				return fail(yieldErr)
			}
			return summary, nil
		}
		return fail(err)
	}
	if ctx.Err() != nil {
		if yieldErr := consume(cancelledResult(ctx.Err())); yieldErr != nil {
			return fail(yieldErr)
		}
	}
	return summary, nil
}

func gitHasCommits(ctx context.Context, top string) (bool, error) {
	cmd := exec.CommandContext(ctx, "git", "-C", top, "rev-parse", "--verify", "--quiet", "HEAD")
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	err := cmd.Run()
	if err == nil {
		return true, nil
	}
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	if errors.Is(err, exec.ErrNotFound) {
		return false, errors.New("git executable not found")
	}
	// Distinguish a genuinely unborn branch (symbolic HEAD pointing to a
	// non-existent ref) from a corrupt repository or unreadable git metadata.
	symCmd := exec.CommandContext(ctx, "git", "-C", top, "symbolic-ref", "-q", "HEAD")
	symOut, symErr := symCmd.Output()
	if symErr != nil {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		return false, errors.New("cannot read git history")
	}
	ref := strings.TrimSpace(string(symOut))
	if ref == "" {
		return false, errors.New("cannot read git history")
	}
	refCmd := exec.CommandContext(ctx, "git", "-C", top, "show-ref", "--verify", "--quiet", ref)
	refCmd.Stdout = io.Discard
	refCmd.Stderr = io.Discard
	refErr := refCmd.Run()
	if refErr == nil {
		return true, nil
	}
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	var exitErr *exec.ExitError
	if errors.As(refErr, &exitErr) && exitErr.ExitCode() == 1 {
		return false, nil
	}
	return false, errors.New("cannot read git history")
}

func gitInput(f *diffFile) Input {
	path := f.path
	if path == "" {
		path = "unknown"
	}
	short := f.sha
	if len(short) > 12 {
		short = short[:12]
	}
	if short == "" {
		short = "unknown"
	}
	label := short + ":" + path
	return Input{Source: "git", Path: &label}
}
