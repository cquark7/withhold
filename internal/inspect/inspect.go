// Package inspect scans bounded local text inputs without rewriting or state.
package inspect

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/cquark7/withhold/internal/detector"
)

const (
	maxRetainedBytes  int64 = 128 * 1024 * 1024
	maxInspectWorkers       = 16
)

// byteBudget bounds total bytes held across concurrent in-flight scan tasks.
// A single input larger than the limit runs exclusively when inUse == 0.
type byteBudget struct {
	mu      sync.Mutex
	cond    *sync.Cond
	limit   int64
	inUse   int64
	peakUse int64
}

func newByteBudget(limit int64) *byteBudget {
	b := &byteBudget{limit: limit}
	b.cond = sync.NewCond(&b.mu)
	return b
}

func (b *byteBudget) acquire(ctx context.Context, n int64) (int64, error) {
	if n < 1 {
		n = 1
	}
	if n > b.limit {
		n = b.limit
	}
	stop := context.AfterFunc(ctx, func() {
		b.mu.Lock()
		b.cond.Broadcast()
		b.mu.Unlock()
	})
	defer stop()

	b.mu.Lock()
	defer b.mu.Unlock()
	for b.inUse > 0 && b.inUse+n > b.limit {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		b.cond.Wait()
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	b.inUse += n
	if b.inUse > b.peakUse {
		b.peakUse = b.inUse
	}
	return n, nil
}

func (b *byteBudget) tryAcquire(delta int64) bool {
	if delta <= 0 {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.inUse+delta > b.limit {
		return false
	}
	b.inUse += delta
	if b.inUse > b.peakUse {
		b.peakUse = b.inUse
	}
	return true
}

func (b *byteBudget) release(n int64) {
	if n <= 0 {
		return
	}
	b.mu.Lock()
	b.inUse -= n
	b.cond.Broadcast()
	b.mu.Unlock()
}

func (b *byteBudget) peak() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.peakUse
}

type Scanner interface {
	Inspect(context.Context, []byte) ([]detector.TextFinding, error)
}

type Options struct {
	Paths            []string
	Text             *string
	Stdin            io.Reader
	Exclude          []string
	SkipPath         func(string) bool
	MaxBytes         int64
	Timeout          time.Duration
	DecodeZshHistory bool
}

type Input struct {
	Source string  `json:"source"`
	Path   *string `json:"path"`
}

func (i Input) Label() string {
	if i.Path != nil {
		return *i.Path
	}
	return "<" + i.Source + ">"
}

type Result struct {
	Input
	Findings []detector.TextFinding
	Bytes    int64
	Scanned  bool
	Skipped  string
	Error    string
}

type Summary struct {
	Complete           bool           `json:"complete"`
	InputsScanned      int            `json:"inputs_scanned"`
	FilesScanned       int            `json:"files_scanned"`
	BytesScanned       int64          `json:"bytes_scanned"`
	Findings           int            `json:"findings"`
	InputsWithFindings int            `json:"inputs_with_findings"`
	Skipped            map[string]int `json:"skipped"`
	Errors             int            `json:"errors"`
}

type target struct {
	abs  string
	info fs.FileInfo
	err  error
}

func contains(parent, child string) bool {
	rel, err := filepath.Rel(parent, child)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func gitMetadataPath(name string) bool {
	for _, part := range strings.Split(filepath.Clean(name), string(filepath.Separator)) {
		if part == ".git" {
			return true
		}
	}
	return false
}

// A recursive root cannot own an explicitly selected path beneath a pruned
// metadata directory or a symlinked directory that discovery will not enter.
func discoveredBy(parent, child string) bool {
	if !contains(parent, child) {
		return false
	}
	relative, _ := filepath.Rel(parent, child)
	parts := strings.Split(relative, string(filepath.Separator))
	path := parent
	for index, part := range parts {
		if part == ".git" {
			return false
		}
		path = filepath.Join(path, part)
		if index < len(parts)-1 {
			info, err := os.Lstat(path)
			if err != nil || !info.IsDir() {
				return false
			}
		}
	}
	return true
}

// Run admits up to GOMAXPROCS (capped at 16) concurrent inputs while bounding
// retained input bytes to 128 MiB (plus one overflow byte per input). Discovery
// and result reordering have the same bounded lookahead so output stays
// deterministic. Workers own their input through reading and scanning;
// unrelated files are never joined.
func Run(ctx context.Context, o Options, scanner Scanner, yield func(Result) error) (Summary, error) {
	summary, err := runInspect(ctx, o, scanner, yield)
	if errors.Is(err, errInspectFindingLimit) {
		return summary, nil
	}
	return summary, err
}

func runInspect(ctx context.Context, o Options, scanner Scanner, yield func(Result) error) (Summary, error) {
	summary := Summary{Complete: true, Skipped: make(map[string]int)}
	if o.MaxBytes <= 0 || o.MaxBytes > maxRetainedBytes || o.Timeout <= 0 {
		return summary, errors.New("invalid inspection limits")
	}
	ctx, cancel := context.WithCancel(ctx)
	var running sync.WaitGroup
	defer func() { cancel(); running.Wait() }()
	workers := max(1, min(runtime.GOMAXPROCS(0), maxInspectWorkers))
	budget := newByteBudget(maxRetainedBytes)
	var pending []<-chan Result
	consume := func(r Result) error {
		err := recordResult(&summary, r, yield)
		if errors.Is(err, errInspectFindingLimit) {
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
	submitTask := func(task func(context.Context) Result) error {
		if len(pending) == workers {
			if err := drainOne(); err != nil {
				return err
			}
		}
		ch := make(chan Result, 1)
		pending = append(pending, ch)
		running.Go(func() {
			ch <- task(ctx)
		})
		return nil
	}
	submitScan := func(need int64, task func(context.Context) Result) error {
		return submitTask(func(taskCtx context.Context) Result {
			reserved, err := budget.acquire(taskCtx, need)
			if err != nil {
				return Result{Input: Input{Source: "scan"}, Error: "cancelled"}
			}
			defer budget.release(reserved)
			job, stop := context.WithTimeout(taskCtx, o.Timeout)
			defer stop()
			return task(job)
		})
	}
	if o.Text != nil {
		need := min(int64(len(*o.Text)), o.MaxBytes) + 1
		err := submitScan(need, func(job context.Context) Result {
			return scanReader(job, Input{Source: "text"}, strings.NewReader(*o.Text), true, o.MaxBytes, int64(len(*o.Text)), nil, nil, scanner)
		})
		if err != nil {
			return summary, err
		}
	} else {
		cwd, err := os.Getwd()
		if err != nil {
			return summary, errors.New("cannot resolve working directory")
		}
		var exclusions []string
		for _, name := range o.Exclude {
			absolute, err := filepath.Abs(name)
			if err != nil {
				return summary, errors.New("cannot resolve exclusion")
			}
			exclusions = append(exclusions, absolute)
		}
		excluded := func(name string) bool {
			for _, exclusion := range exclusions {
				if contains(exclusion, name) {
					return true
				}
			}
			return false
		}
		prefiltered := func(name string) bool {
			return o.SkipPath != nil && o.SkipPath(filepath.ToSlash(name))
		}
		inputFor := func(absolute string) Input {
			name := absolute
			if contains(cwd, absolute) {
				name, _ = filepath.Rel(cwd, absolute)
			}
			return Input{Source: "file", Path: &name}
		}
		var targets []target
		requested := make(map[string]bool)
		for _, name := range o.Paths {
			if name == "-" {
				targets = append(targets, target{abs: "-"})
				continue
			}
			absolute, err := filepath.Abs(name)
			if err != nil {
				return summary, errors.New("cannot resolve input path")
			}
			info, err := os.Lstat(absolute)
			if err == nil {
				captureFileIdentity(info)
			}
			targets = append(targets, target{abs: absolute, info: info, err: err})
			requested[absolute] = true
		}
		for index, t := range targets {
			if ctx.Err() != nil {
				break
			}
			if t.abs == "-" {
				if err := submitScan(o.MaxBytes+1, func(job context.Context) Result {
					return scanReader(job, Input{Source: "stdin"}, o.Stdin, true, o.MaxBytes, -1, nil, nil, scanner)
				}); err != nil {
					return summary, err
				}
				continue
			}
			duplicate := false
			for other, parent := range targets {
				if other != index && (parent.abs == t.abs && other < index || parent.abs != t.abs && parent.info != nil && t.info != nil && parent.info.IsDir() && discoveredBy(parent.abs, t.abs)) {
					duplicate = true
					break
				}
			}
			if duplicate {
				continue
			}
			input := inputFor(t.abs)
			if excluded(t.abs) {
				if err := submitImmediate(Result{Input: input, Skipped: "excluded"}); err != nil {
					return summary, err
				}
				continue
			}
			if gitMetadataPath(t.abs) {
				if err := submitImmediate(Result{Input: input, Skipped: "git-metadata"}); err != nil {
					return summary, err
				}
				continue
			}
			if t.err != nil || !t.info.IsDir() && !t.info.Mode().IsRegular() {
				r := Result{Input: input, Error: "read-error"}
				if t.err == nil {
					r.Error = "unsupported-input"
				}
				if err := submitImmediate(r); err != nil {
					return summary, err
				}
				continue
			}
			if prefiltered(t.abs) {
				if err := submitImmediate(Result{Input: input, Skipped: "default-excluded"}); err != nil {
					return summary, err
				}
				continue
			}
			rootPath, fileName := t.abs, "."
			if !t.info.IsDir() {
				rootPath, fileName = filepath.Dir(t.abs), filepath.Base(t.abs)
			}
			root, err := os.OpenRoot(rootPath)
			if err == nil && t.info.IsDir() {
				actual, statErr := root.Stat(".")
				if statErr != nil || !os.SameFile(t.info, actual) {
					err = errors.New("input directory changed")
				}
			}
			if err != nil {
				if root != nil {
					_ = root.Close()
				}
				if err := submitImmediate(Result{Input: input, Error: "read-error"}); err != nil {
					return summary, err
				}
				continue
			}
			visit := func(name string, expected fs.FileInfo, explicit bool) error {
				input := inputFor(filepath.Join(rootPath, filepath.FromSlash(name)))
				return submitTask(func(taskCtx context.Context) Result {
					if taskCtx.Err() != nil {
						return Result{Input: input, Error: "cancelled"}
					}
					f, actual, err := openRegular(root, name, expected)
					if err != nil {
						return Result{Input: input, Error: "read-error"}
					}
					defer f.Close()
					sizeHint := actual.Size()
					reserved, err := budget.acquire(taskCtx, min(max(sizeHint, 0), o.MaxBytes)+1)
					if err != nil {
						return Result{Input: input, Error: "cancelled"}
					}
					defer func() { budget.release(reserved) }()
					job, stop := context.WithTimeout(taskCtx, o.Timeout)
					defer stop()
					return scanReaderCore(job, input, f, explicit, o.DecodeZshHistory, o.MaxBytes, sizeHint, budget, &reserved, scanner)
				})
			}
			if !t.info.IsDir() {
				err = visit(fileName, t.info, true)
			} else {
				err = fs.WalkDir(root.FS(), ".", func(name string, entry fs.DirEntry, walkErr error) error {
					if ctx.Err() != nil {
						return ctx.Err()
					}
					absolute := filepath.Join(rootPath, filepath.FromSlash(name))
					input := inputFor(absolute)
					if walkErr != nil {
						return submitImmediate(Result{Input: input, Error: "walk-error"})
					}
					if excluded(absolute) || entry.IsDir() && entry.Name() == ".git" || prefiltered(absolute) {
						reason := "excluded"
						if !excluded(absolute) {
							reason = "default-excluded"
							if entry.IsDir() && entry.Name() == ".git" {
								reason = "git-metadata"
							}
						}
						if err := submitImmediate(Result{Input: input, Skipped: reason}); err != nil {
							return err
						}
						if entry.IsDir() {
							return fs.SkipDir
						}
						return nil
					}
					if entry.IsDir() {
						return nil
					}
					if !entry.Type().IsRegular() {
						reason := "non-regular"
						if entry.Type()&os.ModeSymlink != 0 {
							reason = "symlink"
						}
						r := Result{Input: input, Skipped: reason}
						if requested[absolute] {
							r.Error = "unsupported-input"
						}
						return submitImmediate(r)
					}
					info, infoErr := entry.Info()
					if infoErr != nil {
						return submitImmediate(Result{Input: input, Error: "read-error"})
					}
					captureFileIdentity(info)
					return visit(name, info, requested[absolute])
				})
			}
			if errors.Is(err, errInspectFindingLimit) {
				_ = root.Close()
				return summary, err
			}
			// Submitted tasks retain the root handle until all reads complete.
			drainErr := drain()
			_ = root.Close()
			if drainErr != nil {
				return summary, drainErr
			}
			if err != nil && ctx.Err() == nil {
				return summary, err
			}
		}
	}
	if err := drain(); err != nil {
		return summary, err
	}
	if ctx.Err() != nil {
		if err := consume(Result{Input: Input{Source: "scan"}, Error: "cancelled"}); err != nil {
			return summary, err
		}
	}
	return summary, nil
}

func openRegular(root *os.Root, name string, expected fs.FileInfo) (*os.File, fs.FileInfo, error) {
	f, err := openRead(root, name)
	if err != nil {
		return nil, nil, err
	}
	actual, err := f.Stat()
	if err != nil || !actual.Mode().IsRegular() || (expected != nil && !os.SameFile(expected, actual)) {
		_ = f.Close()
		return nil, nil, errors.New("input changed or is not a regular file")
	}
	if !openReadNoFollow {
		current, pathErr := root.Lstat(name)
		if pathErr != nil || !current.Mode().IsRegular() || !os.SameFile(current, actual) {
			_ = f.Close()
			return nil, nil, errors.New("input changed or is not a regular file")
		}
	}
	return f, actual, nil
}

func budgetAllowed(budget *byteBudget, reserved, maxBytes int64) int64 {
	if budget == nil {
		return maxBytes + 1
	}
	if reserved == budget.limit && maxBytes >= budget.limit {
		return maxBytes + 1
	}
	return reserved
}

func scanReader(ctx context.Context, input Input, reader io.Reader, explicit bool, maxBytes, sizeHint int64, budget *byteBudget, reserved *int64, scanner Scanner) Result {
	return scanReaderCore(ctx, input, reader, explicit, false, maxBytes, sizeHint, budget, reserved, scanner)
}

func scanReaderCore(ctx context.Context, input Input, reader io.Reader, explicit, decodeZsh bool, maxBytes, sizeHint int64, budget *byteBudget, reserved *int64, scanner Scanner) Result {
	r := Result{Input: input}
	if reader == nil {
		r.Error = "read-error"
		return r
	}
	if closer, ok := reader.(io.Closer); ok {
		stop := context.AfterFunc(ctx, func() { _ = closer.Close() })
		defer stop()
	}
	data, skipped, readErr := readWithinBudget(ctx, reader, maxBytes, sizeHint, budget, reserved)
	if skipped == "" && readErr == nil && int64(len(data)) <= maxBytes && decodeZsh && !utf8.Valid(data) {
		if decoded, ok := unMetafyZsh(data); ok {
			data = decoded
		}
	}
	switch {
	case skipped != "":
		r.Skipped = skipped
	case readErr != nil:
		r.Error = "read-error"
	case int64(len(data)) > maxBytes:
		r.Error = "over-cap"
	case !utf8.Valid(data):
		r.Skipped = "binary"
	default:
		var err error
		r.Findings, err = scanner.Inspect(ctx, data)
		if err != nil {
			r.Error = "scanner-error"
			if errors.Is(err, detector.ErrFindingLimit) {
				r.Error = "finding-limit"
			}
		} else {
			r.Scanned, r.Bytes = true, int64(len(data))
		}
	}
	if explicit && r.Skipped != "" {
		r.Error = "unsupported-input"
	}
	if ctx.Err() != nil {
		r.Scanned, r.Findings, r.Bytes = false, nil, 0
		r.Error = "cancelled"
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			r.Error = "timeout"
		}
	}
	return r
}

// unMetafyZsh decodes zsh's 0x83 metafication escaping used in zsh history
// files (which turns non-ASCII UTF-8 characters containing bytes 0x83..0x9e
// into invalid UTF-8). Returns false for files with raw NUL bytes or data that
// does not decode to valid UTF-8 so genuine binary files still fail closed.
func unMetafyZsh(data []byte) ([]byte, bool) {
	if bytes.IndexByte(data, 0) >= 0 || bytes.IndexByte(data, 0x83) < 0 {
		return nil, false
	}
	out := make([]byte, 0, len(data))
	for i := 0; i < len(data); i++ {
		if data[i] == 0x83 {
			if i+1 >= len(data) {
				return nil, false
			}
			i++
			b := data[i] ^ 0x20
			if b == 0 {
				return nil, false
			}
			out = append(out, b)
			continue
		}
		out = append(out, data[i])
	}
	if !utf8.Valid(out) {
		return nil, false
	}
	return out, true
}

// readWithinBudget reads up to maxBytes+1 bytes from reader while keeping
// retained bytes accounted for in budget. When a seekable file grows beyond its
// initial sizeHint under budget contention, it releases its small reservation,
// acquires maxBytes+1 without hold-and-wait, seeks back to 0, and retries once.
func readWithinBudget(ctx context.Context, reader io.Reader, maxBytes, sizeHint int64, budget *byteBudget, reserved *int64) ([]byte, string, error) {
	ensureCapacity := func(wantCap int64, attempt int, drop func()) (retry bool, err error) {
		if budget == nil || wantCap <= budgetAllowed(budget, *reserved, maxBytes) {
			return false, nil
		}
		needExtra := min(wantCap, budget.limit) - *reserved
		if needExtra <= 0 || budget.tryAcquire(needExtra) {
			if needExtra > 0 {
				*reserved += needExtra
			}
			return false, nil
		}
		seeker, ok := reader.(io.Seeker)
		if !ok || attempt > 0 {
			return false, errors.New("input grew beyond reserved budget")
		}
		if drop != nil {
			drop()
		}
		budget.release(*reserved)
		*reserved = 0
		acquired, acqErr := budget.acquire(ctx, maxBytes+1)
		if acqErr != nil {
			return false, acqErr
		}
		*reserved = acquired
		if _, seekErr := seeker.Seek(0, io.SeekStart); seekErr != nil {
			return false, seekErr
		}
		return true, nil
	}

	var prefixBuf [512]byte
	prefixLen := int(min(int64(len(prefixBuf)), maxBytes+1))
	for attempt := 0; attempt < 2; attempt++ {
		n, err := io.ReadFull(reader, prefixBuf[:prefixLen])
		prefixEOF := errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
		if err != nil && !prefixEOF {
			return nil, "", err
		}
		if mime := http.DetectContentType(prefixBuf[:n]); !strings.HasPrefix(mime, "text/") {
			return nil, "binary", nil
		}
		if prefixEOF || int64(n) > maxBytes {
			return prefixBuf[:n], "", nil
		}

		// Choose initial buffer capacity: exact sizeHint+1 on the first pass when
		// known, otherwise a modest chunk that grows geometrically up to maxBytes+1.
		var initCap int64
		switch {
		case sizeHint > int64(n) && sizeHint <= maxBytes:
			initCap = sizeHint + 1
		case sizeHint > maxBytes:
			initCap = maxBytes + 1
		default:
			initCap = min(max(int64(n)*2, 4096), maxBytes+1)
		}
		if retry, err := ensureCapacity(initCap, attempt, nil); err != nil {
			return nil, "", err
		} else if retry {
			sizeHint = -1
			continue
		}

		buf := make([]byte, n, initCap)
		copy(buf, prefixBuf[:n])
		retry := false
		for {
			readN, readErr := io.ReadFull(reader, buf[len(buf):cap(buf)])
			buf = buf[:len(buf)+readN]
			if errors.Is(readErr, io.EOF) || errors.Is(readErr, io.ErrUnexpectedEOF) {
				return buf, "", nil
			}
			if readErr != nil {
				return nil, "", readErr
			}
			if int64(len(buf)) > maxBytes {
				return buf, "", nil
			}
			nextCap := min(max(int64(cap(buf))*2, 4096), maxBytes+1)
			needRetry, capErr := ensureCapacity(nextCap, attempt, func() { buf = nil })
			if capErr != nil {
				return nil, "", capErr
			}
			if needRetry {
				sizeHint = -1
				retry = true
				break
			}
			grown := make([]byte, len(buf), nextCap)
			copy(grown, buf)
			buf = grown
		}
		if retry {
			continue
		}
	}
	return nil, "", errors.New("input grew beyond reserved budget")
}
