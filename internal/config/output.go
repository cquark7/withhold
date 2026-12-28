package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/cquark7/withhold/internal/localstate"
)

// TOML renders the effective public configuration as a reloadable snapshot.
func TOML(c Config) ([]byte, error) {
	return toml.Marshal(c)
}

// UpsertSharedSecret non-destructively inserts or updates [shared.<key>] in
// the raw on-disk config.toml at path without applying environment variable
// overrides, preserving unrelated sections and comments outside the updated
// section. File access is serialized with an advisory lock and written
// privately (0600 / DACL).
func UpsertSharedSecret(path, key string, s SharedSecret) error {
	if !sharedKeyPattern.MatchString(key) {
		return errors.New("shared keys must be uppercase environment variable names")
	}
	if strings.HasPrefix(key, "WITHHOLD_") {
		return errors.New("shared keys must not start with WITHHOLD_")
	}
	check := Defaults()
	check.Shared[key] = s
	if err := check.Validate(); err != nil {
		return err
	}

	return localstate.WithLock(path+".lock", func() error {
		if err := localstate.Regular(path); err != nil {
			return fmt.Errorf("config: %w", err)
		}
		var raw []byte
		data, err := readConfigBytes(path)
		if err != nil {
			if os.IsNotExist(err) {
				raw = []byte("schema = 1\n")
			} else if errors.Is(err, errConfigTooLarge) {
				return err
			} else {
				return fmt.Errorf("cannot read config: %w", err)
			}
		} else {
			existing := Defaults()
			if err := decodeTOML(data, &existing); err != nil {
				return err
			}
			if err := existing.Validate(); err != nil {
				return err
			}
			raw = data
		}

		block := formatSharedSecretBlock(key, s)
		updated := upsertSharedSectionText(string(raw), key, block)
		rendered := []byte(updated)
		if len(rendered) > maxConfigBytes {
			return errConfigTooLarge
		}
		verify := Defaults()
		if err := decodeTOML(rendered, &verify); err != nil {
			return fmt.Errorf("config: updated config.toml is invalid: %w", err)
		}
		if err := verify.Validate(); err != nil {
			return fmt.Errorf("config: updated config.toml is invalid: %w", err)
		}
		return localstate.Write(path, rendered, false)
	})
}

func formatSharedSecretBlock(key string, s SharedSecret) string {
	var b strings.Builder
	b.WriteString("[shared.")
	b.WriteString(key)
	b.WriteString("]\n")
	if len(s.AllowHosts) > 0 {
		b.WriteString("allow_hosts = ")
		b.WriteString(formatTOMLStringSlice(s.AllowHosts))
		b.WriteByte('\n')
	}
	if len(s.AllowMethods) > 0 {
		b.WriteString("allow_methods = ")
		b.WriteString(formatTOMLStringSlice(s.AllowMethods))
		b.WriteByte('\n')
	}
	if len(s.AllowPaths) > 0 {
		b.WriteString("allow_paths = ")
		b.WriteString(formatTOMLStringSlice(s.AllowPaths))
		b.WriteByte('\n')
	}
	if s.Placeholder != "" {
		b.WriteString("placeholder = ")
		b.WriteString(formatTOMLString(s.Placeholder))
		b.WriteByte('\n')
	}
	if s.Approve {
		b.WriteString("approve = true\n")
	}
	if len(s.ApproveMethods) > 0 {
		b.WriteString("approve_methods = ")
		b.WriteString(formatTOMLStringSlice(s.ApproveMethods))
		b.WriteByte('\n')
	}
	return b.String()
}

func formatTOMLString(s string) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	return strings.TrimSuffix(buf.String(), "\n")
}

func formatTOMLStringSlice(items []string) string {
	parts := make([]string, len(items))
	for i, item := range items {
		parts[i] = formatTOMLString(item)
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

func upsertSharedSectionText(raw, key, block string) string {
	normalized := strings.ReplaceAll(raw, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	headerTarget := "[shared." + key + "]"

	start := -1
	end := len(lines)
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if isTOMLTableHeader(trimmed, headerTarget) {
			start = i
			for j := i + 1; j < len(lines); j++ {
				nextTrim := strings.TrimSpace(lines[j])
				if strings.HasPrefix(nextTrim, "[") {
					end = j
					break
				}
			}
			break
		}
	}
	if start >= 0 {
		// Preserve trailing blank lines immediately preceding the next section.
		trailingBlanks := 0
		for end-trailingBlanks > start+1 && strings.TrimSpace(lines[end-trailingBlanks-1]) == "" {
			trailingBlanks++
		}
		var out strings.Builder
		for _, l := range lines[:start] {
			out.WriteString(l)
			out.WriteByte('\n')
		}
		out.WriteString(block)
		for range trailingBlanks {
			out.WriteByte('\n')
		}
		if end < len(lines) {
			out.WriteString(strings.Join(lines[end:], "\n"))
		}
		res := out.String()
		if !strings.HasSuffix(res, "\n") {
			res += "\n"
		}
		return res
	}

	// Remove an existing inline `KEY = ...` (single-line or multiline) inside `[shared]` if present.
	inShared := false
	skipDepth := 0
	filtered := make([]string, 0, len(lines))
	for _, line := range lines {
		if skipDepth > 0 {
			skipDepth += tomlNestingDelta(line)
			if skipDepth < 0 {
				skipDepth = 0
			}
			continue
		}
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") {
			inShared = isTOMLTableHeader(trimmed, "[shared]")
		} else if inShared {
			if eq := strings.IndexByte(trimmed, '='); eq > 0 && strings.TrimSpace(trimmed[:eq]) == key {
				if delta := tomlNestingDelta(trimmed[eq+1:]); delta > 0 {
					skipDepth = delta
				}
				continue
			}
		}
		filtered = append(filtered, line)
	}
	base := strings.Join(filtered, "\n")
	var out strings.Builder
	out.WriteString(base)
	if len(base) > 0 {
		if !strings.HasSuffix(base, "\n") {
			out.WriteByte('\n')
		}
		if !strings.HasSuffix(base, "\n\n") {
			out.WriteByte('\n')
		}
	}
	out.WriteString(block)
	return out.String()
}

func tomlNestingDelta(s string) int {
	delta := 0
	inDouble := false
	inSingle := false
	escaped := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inDouble {
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
			} else if ch == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			if ch == '\'' {
				inSingle = false
			}
			continue
		}
		switch ch {
		case '#':
			return delta
		case '"':
			inDouble = true
		case '\'':
			inSingle = true
		case '{', '[':
			delta++
		case '}', ']':
			delta--
		}
	}
	return delta
}

func isTOMLTableHeader(trimmed, target string) bool {
	if trimmed == target {
		return true
	}
	if strings.HasPrefix(trimmed, target) {
		rest := strings.TrimSpace(trimmed[len(target):])
		return strings.HasPrefix(rest, "#")
	}
	return false
}
