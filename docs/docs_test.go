// Package docs owns documentation checks for the public Markdown files.
package docs

import (
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"testing"
	"unicode"
)

var (
	linkStart     = regexp.MustCompile(`\[[^\]\n]*\]\(`)
	atxHeading    = regexp.MustCompile(`^ {0,3}#{1,6}(?:[ \t]+(.*?))?[ \t]*$`)
	closingHashes = regexp.MustCompile(`[ \t]+#+[ \t]*$`)
	inlineLink    = regexp.MustCompile(`\[([^\]]*)\]\([^)]*\)`)
)

func repositoryRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate docs test source")
	}
	return filepath.Dir(filepath.Dir(file))
}

// publicDocs returns the root documents and every Markdown file under docs/.
func publicDocs(t *testing.T, root string) []string {
	t.Helper()
	var files []string
	for _, name := range []string{
		"AGENTS.md",
		"CODE_OF_CONDUCT.md",
		"README.md",
		"CONTRACTS.md",
		"CONTRIBUTING.md",
		"SUPPORT.md",
		"SECURITY.md",
		filepath.Join("skills", "withhold", "SKILL.md"),
	} {
		path := filepath.Join(root, name)
		if info, err := os.Stat(path); err != nil || info.IsDir() {
			t.Fatalf("required document %s is missing", name)
		}
		files = append(files, path)
	}
	docsDir := filepath.Join(root, "docs")
	err := filepath.WalkDir(docsDir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		if strings.EqualFold(filepath.Ext(entry.Name()), ".md") {
			files = append(files, path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk docs: %v", err)
	}
	sort.Strings(files)
	return files
}

func TestDocumentationLinksAndAnchors(t *testing.T) {
	t.Parallel()
	root := repositoryRoot(t)
	files := publicDocs(t, root)
	anchors := make(map[string]map[string]bool)
	anchorSet := func(path string) map[string]bool {
		if set, ok := anchors[path]; ok {
			return set
		}
		set, err := headingAnchors(path)
		if err != nil {
			t.Fatalf("read headings from %s: %v", path, err)
		}
		anchors[path] = set
		return set
	}
	checkedLinks, checkedAnchors := 0, 0
	for _, source := range files {
		content, err := os.ReadFile(source)
		if err != nil {
			t.Fatalf("read %s: %v", source, err)
		}
		cleaned := stripInlineCode(stripFencedCode(string(content)))
		for _, match := range linkStart.FindAllStringIndex(cleaned, -1) {
			target, ok := linkDestination(cleaned, match[1])
			if !ok {
				continue
			}
			checkedLinks++
			line := 1 + strings.Count(cleaned[:match[0]], "\n")
			if checkTarget(t, root, source, line, target, anchorSet) {
				checkedAnchors++
			}
		}
	}
	if checkedLinks == 0 || checkedAnchors == 0 {
		t.Fatalf("documentation link check inspected %d links and %d anchors, want non-zero checks", checkedLinks, checkedAnchors)
	}
}

var archRepoPath = regexp.MustCompile("`((?:cmd|internal)/[A-Za-z0-9_./*-]+)`")

func TestArchitectureFileMapPathsExist(t *testing.T) {
	t.Parallel()
	root := repositoryRoot(t)
	archPath := filepath.Join(root, "docs", "architecture.md")
	data, err := os.ReadFile(archPath)
	if err != nil {
		t.Fatalf("read architecture.md: %v", err)
	}
	matches := archRepoPath.FindAllStringSubmatch(string(data), -1)
	if len(matches) == 0 {
		t.Fatal("expected cmd/ or internal/ paths in docs/architecture.md")
	}
	for _, m := range matches {
		rel := m[1]
		if strings.Contains(rel, "*") {
			globMatches, err := filepath.Glob(filepath.Join(root, filepath.FromSlash(rel)))
			if err != nil || len(globMatches) == 0 {
				t.Errorf("docs/architecture.md glob %q matched no files", rel)
			}
			continue
		}
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(rel))); err != nil {
			t.Errorf("docs/architecture.md references missing path %q", rel)
		}
	}
}

func checkTarget(t *testing.T, root, source string, line int, target string, anchorSet func(string) map[string]bool) bool {
	t.Helper()
	where := fmt.Sprintf("%s:%d", relativePath(root, source), line)
	if target == "" {
		t.Errorf("%s: empty link target", where)
		return false
	}
	lower := strings.ToLower(target)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "mailto:") {
		return false
	}
	pathPart, fragment, hasFragment := strings.Cut(target, "#")
	if i := strings.IndexByte(pathPart, '?'); i >= 0 {
		pathPart = pathPart[:i]
	}
	if decoded, err := url.PathUnescape(pathPart); err == nil {
		pathPart = decoded
	} else {
		t.Errorf("%s: invalid link path %q: %v", where, target, err)
		return false
	}
	if decoded, err := url.PathUnescape(fragment); err == nil {
		fragment = decoded
	} else {
		t.Errorf("%s: invalid link fragment %q: %v", where, target, err)
		return false
	}

	targetFile := source
	if pathPart != "" {
		if strings.HasPrefix(pathPart, "/") {
			targetFile = filepath.Join(root, filepath.FromSlash(strings.TrimPrefix(pathPart, "/")))
		} else {
			targetFile = filepath.Join(filepath.Dir(source), filepath.FromSlash(pathPart))
		}
		if _, err := os.Stat(targetFile); err != nil {
			t.Errorf("%s: relative link %q points to missing path %s", where, target, relativePath(root, targetFile))
			return false
		}
	}
	if !hasFragment || fragment == "" {
		return false
	}
	if !strings.EqualFold(filepath.Ext(targetFile), ".md") {
		t.Errorf("%s: anchor %q requires a Markdown target, got %s", where, fragment, relativePath(root, targetFile))
		return false
	}
	if !anchorSet(targetFile)[fragment] {
		t.Errorf("%s: link %q references missing heading anchor %q in %s", where, target, fragment, relativePath(root, targetFile))
	}
	return true
}

// linkDestination parses the destination of a Markdown inline link beginning
// just after "(". It handles balanced parentheses, angle-bracket destinations,
// and optional titles.
func linkDestination(content string, start int) (string, bool) {
	depth := 1
	angle := false
	end := -1
	for i := start; i < len(content); i++ {
		c := content[i]
		if c == '\n' {
			return "", false
		}
		if c == '\\' && i+1 < len(content) {
			i++
			continue
		}
		if i == start && c == '<' {
			angle = true
			continue
		}
		if angle {
			if c == '>' {
				angle = false
			}
			continue
		}
		switch c {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				end = i
			}
		}
		if end >= 0 {
			break
		}
	}
	if end < 0 {
		return "", false
	}
	inner := strings.TrimSpace(content[start:end])
	if inner == "" {
		return "", true
	}
	if inner[0] == '<' {
		if close := strings.IndexByte(inner, '>'); close > 0 {
			return inner[1:close], true
		}
	}
	if i := strings.IndexAny(inner, " \t"); i >= 0 {
		inner = inner[:i]
	}
	return inner, true
}

// stripFencedCode blanks fenced code blocks while preserving line numbers so
// example snippets cannot look like real documentation links.
func stripFencedCode(content string) string {
	lines := strings.Split(content, "\n")
	var out strings.Builder
	out.Grow(len(content))
	var fenceChar byte
	fenceLen := 0
	for _, line := range lines {
		trimmed := strings.TrimLeft(line, " ")
		indent := len(line) - len(trimmed)
		if fenceLen == 0 {
			if indent <= 3 && len(trimmed) >= 3 && (trimmed[0] == '`' || trimmed[0] == '~') {
				ch := trimmed[0]
				n := 0
				for n < len(trimmed) && trimmed[n] == ch {
					n++
				}
				if n >= 3 {
					fenceChar, fenceLen = ch, n
					out.WriteByte('\n')
					continue
				}
			}
			out.WriteString(line)
			out.WriteByte('\n')
			continue
		}
		if indent <= 3 {
			n := 0
			for n < len(trimmed) && trimmed[n] == fenceChar {
				n++
			}
			if n >= fenceLen && strings.TrimSpace(trimmed[n:]) == "" {
				fenceChar, fenceLen = 0, 0
			}
		}
		out.WriteByte('\n')
	}
	return out.String()
}

// stripInlineCode replaces inline code spans with spaces (preserving newlines)
// so examples such as `[text](missing.md)` are not treated as links.
func stripInlineCode(content string) string {
	var out strings.Builder
	out.Grow(len(content))
	for i := 0; i < len(content); {
		if content[i] != '`' {
			out.WriteByte(content[i])
			i++
			continue
		}
		openEnd := i
		for openEnd < len(content) && content[openEnd] == '`' {
			openEnd++
		}
		run := openEnd - i
		closeStart, closeEnd := -1, -1
		for j := openEnd; j < len(content); {
			if content[j] != '`' {
				j++
				continue
			}
			k := j
			for k < len(content) && content[k] == '`' {
				k++
			}
			if k-j == run {
				closeStart, closeEnd = j, k
				break
			}
			j = k
		}
		if closeStart < 0 {
			out.WriteString(content[i:openEnd])
			i = openEnd
			continue
		}
		for p := i; p < openEnd; p++ {
			out.WriteByte(' ')
		}
		for _, r := range content[openEnd:closeStart] {
			if r == '\n' {
				out.WriteByte('\n')
			} else {
				out.WriteByte(' ')
			}
		}
		for p := closeStart; p < closeEnd; p++ {
			out.WriteByte(' ')
		}
		i = closeEnd
	}
	return out.String()
}

func headingAnchors(path string) (map[string]bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	content := stripFencedCode(string(data))
	used := make(map[string]bool)
	for _, line := range strings.Split(content, "\n") {
		match := atxHeading.FindStringSubmatch(line)
		if match == nil {
			continue
		}
		text := strings.TrimSpace(closingHashes.ReplaceAllString(strings.TrimRight(match[1], " \t"), ""))
		if text == "" {
			continue
		}
		base := slug(text)
		if base == "" {
			continue
		}
		name := base
		if used[name] {
			for n := 1; ; n++ {
				candidate := fmt.Sprintf("%s-%d", base, n)
				if !used[candidate] {
					name = candidate
					break
				}
			}
		}
		used[name] = true
	}
	return used, nil
}

// slug approximates GitHub's heading anchor rules: lowercase, keep Unicode
// letters and numbers plus hyphens and underscores, convert whitespace to
// hyphens, and drop other punctuation.
func slug(text string) string {
	text = inlineLink.ReplaceAllString(text, "$1")
	var out strings.Builder
	for _, r := range strings.ToLower(text) {
		switch {
		case unicode.IsLetter(r), unicode.IsNumber(r), r == '-', r == '_':
			out.WriteRune(r)
		case unicode.IsSpace(r):
			out.WriteRune('-')
		}
	}
	return out.String()
}

func relativePath(root, path string) string {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return path
	}
	return filepath.ToSlash(rel)
}
