package migrate

import (
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

const maxDotEnvBytes = 1 << 20

var dotEnvKeyPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// DotEnvEntry is one parsed dotenv assignment. Values are never echoed in
// errors or reports.
type DotEnvEntry struct {
	Key   string
	Value string
}

// DotEnvParseResult is the value-free metadata and deduplicated entries from a
// dotenv parse. Assignments counts every valid assignment, including duplicate
// keys; Entries holds only the final (last) value for each key.
type DotEnvParseResult struct {
	Entries       []DotEnvEntry
	Warnings      []string
	Assignments   int
	SkippedLines  int
	DuplicateKeys []string
}

// ParseDotEnv parses .env-style assignments, warning about skipped lines and
// duplicate keys. Unterminated quoted values fail closed with a value-free
// error naming the line and variable.
func ParseDotEnv(r io.Reader) (DotEnvParseResult, error) {
	return parseDotEnv(r, false)
}

// ParseDotEnvStrict behaves like ParseDotEnv, except that non-blank,
// non-comment lines lacking a valid KEY=VALUE assignment fail closed with a
// value-free error instead of being skipped.
func ParseDotEnvStrict(r io.Reader) (DotEnvParseResult, error) {
	return parseDotEnv(r, true)
}

// WipeBlockReason returns a value-free reason why a source file must be
// preserved after an import, or "" when every parsed assignment was stored or
// deliberately preserved. Parser warnings (including dynamic shell constructs
// and unresolved references), skipped lines, duplicates, and empty/skipped
// assignments all block wiping; guidance warnings such as live-key and
// public-prefix notices do not pass through this predicate.
func WipeBlockReason(result DotEnvParseResult, persisted int) string {
	if result.Assignments == 0 {
		return "no variables were imported from this file"
	}
	if len(result.DuplicateKeys) > 0 {
		return fmt.Sprintf("variable %q was assigned more than once", result.DuplicateKeys[0])
	}
	if result.SkippedLines > 0 {
		return fmt.Sprintf("%d line(s) could not be read as KEY=VALUE assignments", result.SkippedLines)
	}
	if len(result.Warnings) > 0 {
		return "file has warnings that need review"
	}
	if persisted < result.Assignments {
		return "not every value was stored or already present"
	}
	return ""
}

func parseDotEnv(r io.Reader, strict bool) (DotEnvParseResult, error) {
	if r == nil {
		return DotEnvParseResult{Entries: []DotEnvEntry{}}, nil
	}
	data, err := io.ReadAll(io.LimitReader(r, maxDotEnvBytes+1))
	if err != nil {
		return DotEnvParseResult{}, errors.New("init: cannot read dotenv input")
	}
	if len(data) > maxDotEnvBytes {
		return DotEnvParseResult{}, fmt.Errorf("init: dotenv input exceeds %d bytes", maxDotEnvBytes)
	}
	if len(data) >= 2 && ((data[0] == 0xff && data[1] == 0xfe) || (data[0] == 0xfe && data[1] == 0xff)) {
		return DotEnvParseResult{}, errors.New("input appears to be UTF-16 encoded; save the file as UTF-8 and retry")
	}
	text := string(data)
	text = strings.TrimPrefix(text, "\ufeff")
	text = strings.ReplaceAll(text, "\r\n", "\n")

	entries := make([]DotEnvEntry, 0)
	indexByKey := make(map[string]int)
	valuesByKey := make(map[string]string)
	duplicateSeen := make(map[string]bool)
	warnings := make([]string, 0)
	duplicateKeys := make([]string, 0)
	assignments := 0
	skippedLines := 0

	lines := strings.Split(text, "\n")
	for i := 0; i < len(lines); i++ {
		lineNumber := i + 1
		line := strings.TrimSpace(lines[i])
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "export") && len(line) > len("export") &&
			(line[len("export")] == ' ' || line[len("export")] == '\t') {
			line = strings.TrimLeft(line[len("export"):], " \t")
		}
		index := strings.IndexByte(line, '=')
		if index < 0 {
			if strict {
				return DotEnvParseResult{}, fmt.Errorf("line %d is not a valid KEY=VALUE assignment", lineNumber)
			}
			warnings = append(warnings, fmt.Sprintf("skipped line %d: not a valid KEY=VALUE assignment", lineNumber))
			skippedLines++
			continue
		}
		key := strings.TrimSpace(line[:index])
		if !dotEnvKeyPattern.MatchString(key) {
			if strict {
				return DotEnvParseResult{}, fmt.Errorf("line %d has an invalid variable name (use letters, digits, or '_')", lineNumber)
			}
			warnings = append(warnings, fmt.Sprintf("skipped line %d: invalid variable name (use letters, digits, or '_')", lineNumber))
			skippedLines++
			continue
		}
		rawVal := line[index+1:]
		trimmed := strings.TrimLeft(rawVal, " \t")
		var value string
		expand := false
		switch {
		case strings.HasPrefix(trimmed, "'"):
			body := trimmed[1:]
			closed := false
			if end := strings.IndexByte(body, '\''); end >= 0 {
				value = body[:end]
				closed = true
			} else {
				var b strings.Builder
				b.WriteString(body)
				for i+1 < len(lines) {
					i++
					next := lines[i]
					if end := strings.IndexByte(next, '\''); end >= 0 {
						b.WriteByte('\n')
						b.WriteString(next[:end])
						closed = true
						break
					}
					b.WriteByte('\n')
					b.WriteString(next)
				}
				value = b.String()
			}
			if !closed {
				return DotEnvParseResult{}, fmt.Errorf("line %d: variable %q has an unclosed single-quoted value; add the closing quote", lineNumber, key)
			}
		case strings.HasPrefix(trimmed, "\""):
			expand = true
			var closed bool
			var b strings.Builder
			body := trimmed[1:]
			for {
				chunk, done := parseDoubleQuotedChunk(body)
				b.WriteString(chunk)
				if done {
					closed = true
					break
				}
				if i+1 >= len(lines) {
					break
				}
				i++
				b.WriteByte('\n')
				body = lines[i]
			}
			if !closed {
				return DotEnvParseResult{}, fmt.Errorf("line %d: variable %q has an unclosed double-quoted value; add the closing quote", lineNumber, key)
			}
			value = b.String()
		default:
			expand = true
			if idx := inlineCommentIndex(rawVal); idx >= 0 {
				rawVal = rawVal[:idx]
			}
			value = strings.TrimSpace(rawVal)
		}

		if expand {
			if strings.Contains(value, "$(") || strings.Contains(value, "`") {
				warnings = append(warnings, fmt.Sprintf("variable %q contains shell command substitution; review the stored value before running", key))
			}
			expanded, hasUnresolved := expandInFileVars(value, valuesByKey)
			value = expanded
			if hasUnresolved {
				warnings = append(warnings, fmt.Sprintf("variable %q contains unresolved $ reference(s); review the stored value if it was meant literally", key))
			}
		}

		assignments++
		valuesByKey[key] = value
		if at, ok := indexByKey[key]; ok {
			if !duplicateSeen[key] {
				duplicateSeen[key] = true
				duplicateKeys = append(duplicateKeys, key)
				warnings = append(warnings, fmt.Sprintf("variable %q is assigned more than once; using the last value", key))
			}
			entries[at].Value = value
		} else {
			indexByKey[key] = len(entries)
			entries = append(entries, DotEnvEntry{Key: key, Value: value})
		}
	}
	return DotEnvParseResult{
		Entries:       entries,
		Warnings:      warnings,
		Assignments:   assignments,
		SkippedLines:  skippedLines,
		DuplicateKeys: duplicateKeys,
	}, nil
}

func parseDoubleQuotedChunk(body string) (string, bool) {
	var b strings.Builder
	for i := 0; i < len(body); i++ {
		switch body[i] {
		case '"':
			return b.String(), true
		case '\\':
			if i+1 >= len(body) {
				b.WriteByte('\\')
				continue
			}
			i++
			switch body[i] {
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case '"':
				b.WriteByte('"')
			case '\\':
				b.WriteByte('\\')
			case '$':
				// Preserve escaped \$ as a literal dollar sign via a
				// sentinel decoded by expandInFileVars.
				b.WriteString("\x00DOLLAR\x00")
			default:
				b.WriteByte('\\')
				b.WriteByte(body[i])
			}
		default:
			b.WriteByte(body[i])
		}
	}
	return b.String(), false
}

func expandInFileVars(raw string, defined map[string]string) (string, bool) {
	if !strings.Contains(raw, "$") && !strings.Contains(raw, "\x00DOLLAR\x00") {
		return raw, false
	}
	var b strings.Builder
	hasUnresolved := false
	for i := 0; i < len(raw); i++ {
		if strings.HasPrefix(raw[i:], "\x00DOLLAR\x00") {
			b.WriteByte('$')
			i += len("\x00DOLLAR\x00") - 1
			continue
		}
		if raw[i] != '$' || i+1 >= len(raw) {
			b.WriteByte(raw[i])
			continue
		}
		if raw[i+1] == '{' {
			end := strings.IndexByte(raw[i+2:], '}')
			if end > 0 {
				name := raw[i+2 : i+2+end]
				if dotEnvKeyPattern.MatchString(name) {
					if val, ok := defined[name]; ok {
						b.WriteString(val)
					} else {
						b.WriteString(raw[i : i+2+end+1])
						hasUnresolved = true
					}
					i += 2 + end
					continue
				}
			}
		} else if isIdentStart(raw[i+1]) {
			j := i + 2
			for j < len(raw) && isIdentPart(raw[j]) {
				j++
			}
			name := raw[i+1 : j]
			if val, ok := defined[name]; ok {
				b.WriteString(val)
			} else {
				b.WriteString(raw[i:j])
				hasUnresolved = true
			}
			i = j - 1
			continue
		}
		b.WriteByte(raw[i])
	}
	return b.String(), hasUnresolved
}

func isIdentStart(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_'
}

func isIdentPart(c byte) bool {
	return isIdentStart(c) || (c >= '0' && c <= '9')
}

func inlineCommentIndex(raw string) int {
	for i := 0; i < len(raw); i++ {
		if raw[i] != '#' || i == 0 {
			continue
		}
		if raw[i-1] == ' ' || raw[i-1] == '\t' {
			return i
		}
	}
	return -1
}
