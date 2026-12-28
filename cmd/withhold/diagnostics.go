package main

import (
	"fmt"
	"io"
	"strings"
)

// writeError writes one CLI error line to w, normalizing prefixes so a
// diagnostic never emits two program/label prefixes (for example
// "withhold: init: ..." or "withhold: withhold.toml: ...").
func writeError(w io.Writer, err error) {
	writeErrorMessage(w, err.Error())
}

func writeErrorMessage(w io.Writer, message string) {
	fmt.Fprintln(w, formatErrorLine(message))
}

func formatErrorLine(message string) string {
	if message == "" {
		return "withhold: unknown error"
	}
	if strings.HasPrefix(message, "withhold:") || strings.HasPrefix(message, "withhold.toml:") {
		return message
	}
	label, rest, ok := strings.Cut(message, ": ")
	if !ok || !isDiagnosticLabel(label) {
		return "withhold: " + message
	}
	if strings.Contains(label, ".") {
		return message
	}
	// internal/mcp errors are prefixed "mcp: "; render them as plain
	// diagnostics instead of "withhold mcp: ...". Command usage errors use
	// commandUsageError directly and never pass through formatErrorLine.
	if label == "mcp" {
		return "withhold: " + rest
	}
	if _, isCommand := commands[label]; isCommand {
		return "withhold " + label + ": " + rest
	}
	return "withhold: " + rest
}

func isDiagnosticLabel(label string) bool {
	if label == "" {
		return false
	}
	for _, r := range label {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.' {
			continue
		}
		return false
	}
	return true
}
