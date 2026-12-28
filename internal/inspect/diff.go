package inspect

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"os/exec"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/cquark7/withhold/internal/detector"
)

const (
	defaultDiffMaxBytes = 32 * 1024 * 1024
	maxDiffMaxBytes     = 128 * 1024 * 1024
	defaultDiffTimeout  = 10 * time.Second
)

func normalizeScanOptions(maxBytes *int64, timeout *time.Duration, repoDir *string) bool {
	if *maxBytes <= 0 {
		*maxBytes = defaultDiffMaxBytes
	}
	if *maxBytes > maxDiffMaxBytes || *timeout < 0 {
		return false
	}
	if *timeout == 0 {
		*timeout = defaultDiffTimeout
	}
	if *repoDir == "" {
		*repoDir = "."
	}
	return true
}

func cancelledResult(err error) Result {
	code := "cancelled"
	if errors.Is(err, context.DeadlineExceeded) {
		code = "timeout"
	}
	return Result{Input: Input{Source: "scan"}, Error: code}
}

type diffLine struct {
	text   string
	lineNo int
}

type diffFile struct {
	path    string
	sha     string
	hunks   [][]diffLine
	bytes   int64
	overCap bool
	binary  bool
	skip    bool
}

func (f *diffFile) hasLines() bool {
	for _, h := range f.hunks {
		if len(h) > 0 {
			return true
		}
	}
	return false
}

type diffChunk struct {
	data    []byte
	lineMap []int
}

type diffParser struct {
	maxBytes int64
	history  bool
	skipPath func(string) bool
	emit     func(*diffFile) error

	current   *diffFile
	inHunk    bool
	newHunk   bool
	combined  bool
	parents   int
	curLine   int
	commitSHA string
}

func streamGitDiff(ctx context.Context, top string, subcmd []string, label string, p *diffParser) error {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	args := append([]string{"-C", top}, subcmd...)
	cmd := exec.CommandContext(runCtx, "git", args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return errors.New("cannot read " + label)
	}
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return errors.New("git executable not found")
		}
		return errors.New("cannot read " + label)
	}
	reader := bufio.NewReader(stdout)
	limit := boundedLineLimit(p.maxBytes)
	var parseErr error
	for {
		line, truncated, hasNUL, readErr := readBoundedLine(reader, limit)
		if len(line) > 0 || truncated || hasNUL || readErr == nil {
			if err := p.line(line, truncated, hasNUL); err != nil {
				parseErr = err
				break
			}
		}
		if readErr != nil {
			if !errors.Is(readErr, io.EOF) {
				if ctx.Err() != nil {
					parseErr = ctx.Err()
				} else {
					parseErr = errors.New("cannot read " + label)
				}
			}
			break
		}
	}
	if parseErr == nil {
		parseErr = p.finish()
	}
	if parseErr != nil {
		cancel()
		_ = cmd.Wait()
		return parseErr
	}
	if err := cmd.Wait(); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("cannot read " + label)
	}
	return nil
}

func (p *diffParser) line(line string, truncated, hasNUL bool) error {
	if p.history {
		if sha, ok := parseCommitHeader(line); ok && !truncated {
			if err := p.finish(); err != nil {
				return err
			}
			p.commitSHA = sha
			p.inHunk = false
			p.combined = false
			p.parents = 0
			return nil
		}
	}
	if !truncated && strings.HasPrefix(line, "diff --git ") {
		if err := p.finish(); err != nil {
			return err
		}
		p.current = &diffFile{path: parseDiffGitPath(line), sha: p.commitSHA}
		p.applySkip(p.current)
		p.inHunk = false
		p.combined = false
		p.parents = 0
		return nil
	}
	if p.history && !truncated && (strings.HasPrefix(line, "diff --cc ") || strings.HasPrefix(line, "diff --combined ")) {
		if err := p.finish(); err != nil {
			return err
		}
		p.current = &diffFile{path: parseCombinedDiffPath(line), sha: p.commitSHA}
		p.applySkip(p.current)
		p.inHunk = false
		p.combined = true
		p.parents = 0
		return nil
	}
	if p.inHunk {
		if isHunkHeader(line) {
			p.newHunk = true
			if p.history {
				p.startHunk(line)
			} else if start, ok := parseHunkNewStart(line); ok {
				p.curLine = start
			}
			return nil
		}
		if truncated {
			p.truncatedHunkLine(line, hasNUL)
			return nil
		}
		if strings.HasPrefix(line, "\\") {
			return nil
		}
		if p.combined {
			p.combinedLine(line, hasNUL)
			return nil
		}
		switch {
		case strings.HasPrefix(line, "+"):
			if p.current != nil {
				p.addLine(line[1:], p.curLine, hasNUL)
				p.curLine++
			}
			return nil
		case strings.HasPrefix(line, "-"):
			return nil
		case strings.HasPrefix(line, " "):
			if hasNUL {
				p.markBinary()
			}
			p.curLine++
			return nil
		default:
			return nil
		}
	}
	line = strings.TrimSuffix(line, "\r")
	if !truncated && strings.HasPrefix(line, "+++ ") {
		if p.current == nil {
			p.current = &diffFile{sha: p.commitSHA}
		}
		if path := parseDiffPath(line[4:]); path != "" {
			p.current.path = path
			p.applySkip(p.current)
		}
		return nil
	}
	if !truncated && (strings.HasPrefix(line, "Binary files ") || line == "GIT binary patch") {
		if p.current == nil {
			p.current = &diffFile{sha: p.commitSHA}
		}
		p.current.binary = true
		p.current.hunks = nil
		p.current.bytes = 0
		p.current.overCap = false
		return nil
	}
	if !truncated && isHunkHeader(line) {
		if p.current == nil {
			p.current = &diffFile{sha: p.commitSHA}
		}
		p.newHunk = true
		if p.history {
			p.startHunk(line)
		} else {
			p.inHunk = true
			if start, ok := parseHunkNewStart(line); ok {
				p.curLine = start
			} else {
				p.curLine = 1
			}
		}
	}
	return nil
}

func (p *diffParser) startHunk(line string) {
	ats := 0
	for ats < len(line) && line[ats] == '@' {
		ats++
	}
	p.parents = 1
	p.combined = false
	if ats >= 3 {
		p.parents = ats - 1
		p.combined = true
	}
	p.inHunk = true
	if start, ok := parseHunkNewStart(line); ok {
		p.curLine = start
	} else {
		p.curLine = 1
	}
}

func (p *diffParser) combinedLine(line string, hasNUL bool) {
	if p.parents < 1 || len(line) < p.parents {
		return
	}
	prefix := line[:p.parents]
	if strings.IndexByte(prefix, '-') >= 0 {
		return
	}
	if hasNUL {
		p.markBinary()
	}
	allPlus := true
	for i := 0; i < len(prefix); i++ {
		if prefix[i] != '+' {
			allPlus = false
			break
		}
	}
	if allPlus {
		if p.current != nil {
			p.addLine(line[p.parents:], p.curLine, hasNUL)
		}
	}
	p.curLine++
}

func (p *diffParser) truncatedHunkLine(line string, hasNUL bool) {
	if strings.HasPrefix(line, "\\") {
		return
	}
	if p.combined {
		if p.parents < 1 || len(line) < p.parents {
			if hasNUL {
				p.markBinary()
			} else {
				p.markOverCap()
			}
			return
		}
		prefix := line[:p.parents]
		if strings.IndexByte(prefix, '-') >= 0 {
			return
		}
		if hasNUL {
			p.markBinary()
			p.curLine++
			return
		}
		allPlus := true
		for i := 0; i < len(prefix); i++ {
			if prefix[i] != '+' {
				allPlus = false
				break
			}
		}
		if allPlus {
			p.markOverCap()
		}
		p.curLine++
		return
	}
	switch {
	case strings.HasPrefix(line, "+"):
		if hasNUL {
			p.markBinary()
		} else {
			p.markOverCap()
		}
		p.curLine++
	case strings.HasPrefix(line, " "):
		if hasNUL {
			p.markBinary()
		}
		p.curLine++
	}
}

func (p *diffParser) markBinary() {
	f := p.current
	if f == nil || f.skip || f.binary {
		return
	}
	f.binary = true
	f.hunks = nil
	f.bytes = 0
	f.overCap = false
}

func (p *diffParser) markOverCap() {
	f := p.current
	if f == nil || f.skip || f.binary || f.overCap {
		return
	}
	f.overCap = true
	f.hunks = nil
	f.bytes = 0
}

func (p *diffParser) applySkip(f *diffFile) {
	f.skip = p.skipPath != nil && f.path != "" && p.skipPath(f.path)
	if f.skip {
		f.hunks = nil
		f.bytes = 0
		f.overCap = false
	}
}

func (p *diffParser) addLine(text string, lineNo int, hasNUL bool) {
	f := p.current
	if f == nil || f.skip || f.binary {
		return
	}
	if hasNUL || strings.IndexByte(text, 0) >= 0 {
		f.binary = true
		f.hunks = nil
		f.bytes = 0
		f.overCap = false
		return
	}
	if f.overCap {
		return
	}
	startNew := p.newHunk || len(f.hunks) == 0
	if !startNew {
		last := f.hunks[len(f.hunks)-1]
		if len(last) > 0 && lineNo != last[len(last)-1].lineNo+1 {
			startNew = true
		}
	}
	add := int64(len(text))
	if !startNew && len(f.hunks[len(f.hunks)-1]) > 0 {
		add++
	}
	if f.bytes+add > p.maxBytes {
		f.overCap = true
		f.hunks = nil
		f.bytes = 0
		return
	}
	f.bytes += add
	if startNew {
		f.hunks = append(f.hunks, []diffLine{{text: text, lineNo: lineNo}})
		p.newHunk = false
		return
	}
	lastIdx := len(f.hunks) - 1
	f.hunks[lastIdx] = append(f.hunks[lastIdx], diffLine{text: text, lineNo: lineNo})
}

func (p *diffParser) finish() error {
	f := p.current
	p.current = nil
	p.inHunk = false
	p.newHunk = false
	if f == nil {
		return nil
	}
	return p.emit(f)
}

func diffPayloads(f *diffFile) ([]diffChunk, int64, bool) {
	chunks := make([]diffChunk, 0, len(f.hunks))
	var totalBytes int64
	for _, lines := range f.hunks {
		if len(lines) == 0 {
			continue
		}
		size := 0
		for i, line := range lines {
			if i > 0 {
				size++
			}
			size += len(line.text)
		}
		data := make([]byte, 0, size)
		lineMap := make([]int, 0, len(lines))
		for i, line := range lines {
			if i > 0 {
				data = append(data, '\n')
			}
			data = append(data, line.text...)
			lineMap = append(lineMap, line.lineNo)
		}
		if !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
			return nil, 0, false
		}
		totalBytes += int64(len(data))
		chunks = append(chunks, diffChunk{data: data, lineMap: lineMap})
	}
	return chunks, totalBytes, true
}

func scanDiffChunks(ctx context.Context, timeout time.Duration, scanner Scanner, input Input, chunks []diffChunk) Result {
	r := Result{Input: input}
	job, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var totalBytes int64
	for _, chunk := range chunks {
		findings, err := scanner.Inspect(job, chunk.data)
		if job.Err() != nil {
			r.Error = "cancelled"
			if errors.Is(job.Err(), context.DeadlineExceeded) {
				r.Error = "timeout"
			}
			r.Findings = nil
			return r
		}
		if err != nil {
			r.Error = "scanner-error"
			if errors.Is(err, detector.ErrFindingLimit) {
				r.Error = "finding-limit"
			}
			r.Findings = nil
			return r
		}
		for i := range findings {
			findings[i].StartLine = diffLineNumber(chunk.lineMap, findings[i].StartLine)
			findings[i].EndLine = diffLineNumber(chunk.lineMap, findings[i].EndLine)
		}
		r.Findings = append(r.Findings, findings...)
		totalBytes += int64(len(chunk.data))
	}
	r.Scanned = true
	r.Bytes = totalBytes
	return r
}

func diffLineNumber(lineMap []int, line int) int {
	if line < 1 || line > len(lineMap) {
		return line
	}
	return lineMap[line-1]
}

func parseHunkNewStart(line string) (int, bool) {
	i := 0
	for i < len(line) && line[i] == '@' {
		i++
	}
	if i < 2 {
		return 0, false
	}
	rest := strings.TrimLeft(line[i:], " ")
	plus := strings.IndexByte(rest, '+')
	if plus < 0 {
		return 0, false
	}
	token := rest[plus+1:]
	if cut := strings.IndexAny(token, " ,@"); cut >= 0 {
		token = token[:cut]
	}
	value, err := strconv.Atoi(token)
	if err != nil || value < 0 {
		return 0, false
	}
	return value, true
}

func parseDiffPath(raw string) string {
	raw = strings.TrimSuffix(raw, "\r")
	if value, ok := unquoteGitPath(raw); ok {
		raw = value
	}
	return stripDiffPrefix(raw)
}

func parseDiffGitPath(line string) string {
	rest := strings.TrimSuffix(strings.TrimPrefix(line, "diff --git "), "\r")
	if strings.HasPrefix(rest, "\"") {
		first, remainder, ok := takeGitQuoted(rest)
		if ok {
			if second, _, ok := takeGitQuoted(strings.TrimLeft(remainder, " ")); ok {
				return stripDiffPrefix(second)
			}
			return stripDiffPrefix(first)
		}
	}
	if idx := strings.Index(rest, " b/"); idx >= 0 {
		return stripDiffPrefix("b/" + rest[idx+3:])
	}
	if idx := strings.Index(rest, " \""); idx >= 0 {
		if second, _, ok := takeGitQuoted(rest[idx+1:]); ok {
			return stripDiffPrefix(second)
		}
	}
	return stripDiffPrefix(rest)
}

func parseCombinedDiffPath(line string) string {
	var rest string
	switch {
	case strings.HasPrefix(line, "diff --cc "):
		rest = strings.TrimPrefix(line, "diff --cc ")
	case strings.HasPrefix(line, "diff --combined "):
		rest = strings.TrimPrefix(line, "diff --combined ")
	default:
		return ""
	}
	rest = strings.TrimSuffix(rest, "\r")
	if value, ok := unquoteGitPath(rest); ok {
		rest = value
	}
	return rest
}

func stripDiffPrefix(path string) string {
	if path == "/dev/null" {
		return ""
	}
	if strings.HasPrefix(path, "b/") || strings.HasPrefix(path, "a/") {
		return path[2:]
	}
	return path
}

func unquoteGitPath(raw string) (string, bool) {
	if !strings.HasPrefix(raw, "\"") {
		return raw, true
	}
	value, _, ok := takeGitQuoted(raw)
	return value, ok
}

func takeGitQuoted(raw string) (value, remainder string, ok bool) {
	if len(raw) == 0 || raw[0] != '"' {
		return "", raw, false
	}
	for i := 1; i < len(raw); i++ {
		if raw[i] == '\\' {
			i++
			continue
		}
		if raw[i] == '"' {
			unquoted, err := strconv.Unquote(raw[:i+1])
			if err != nil {
				return "", raw, false
			}
			return unquoted, raw[i+1:], true
		}
	}
	return "", raw, false
}

func parseCommitHeader(line string) (string, bool) {
	line = strings.TrimSuffix(line, "\r")
	if !strings.HasPrefix(line, "commit:") {
		return "", false
	}
	sha := strings.TrimPrefix(line, "commit:")
	if len(sha) < 7 || len(sha) > 64 {
		return "", false
	}
	for i := 0; i < len(sha); i++ {
		c := sha[i]
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F') {
			return "", false
		}
	}
	return strings.ToLower(sha), true
}
