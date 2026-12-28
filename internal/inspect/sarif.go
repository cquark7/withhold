package inspect

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/cquark7/withhold/internal/detector"
)

const (
	sarifSchemaURL = "https://json.schemastore.org/sarif-2.1.0.json"
	sarifVersion   = "2.1.0"
	sarifInfoURI   = "https://github.com/cquark7/withhold"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool        sarifTool         `json:"tool"`
	ColumnKind  string            `json:"columnKind"`
	Results     []sarifResult     `json:"results"`
	Invocations []sarifInvocation `json:"invocations"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string                 `json:"id"`
	ShortDescription     sarifMessage           `json:"shortDescription"`
	FullDescription      sarifMessage           `json:"fullDescription"`
	Help                 sarifMessage           `json:"help"`
	DefaultConfiguration sarifRuleConfiguration `json:"defaultConfiguration"`
	Properties           *sarifRuleProperties   `json:"properties,omitempty"`
}

type sarifRuleConfiguration struct {
	Level string `json:"level"`
}

type sarifRuleProperties struct {
	Tags             []string `json:"tags,omitempty"`
	SecuritySeverity string   `json:"security-severity,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             sarifMessage      `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           sarifRegion           `json:"region"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn"`
	EndLine     int `json:"endLine,omitempty"`
	EndColumn   int `json:"endColumn,omitempty"`
}

type sarifInvocation struct {
	ExecutionSuccessful        bool                `json:"executionSuccessful"`
	ToolExecutionNotifications []sarifNotification `json:"toolExecutionNotifications,omitempty"`
	Properties                 map[string]any      `json:"properties,omitempty"`
}

type sarifNotification struct {
	Level      string           `json:"level"`
	Descriptor *sarifDescriptor `json:"descriptor,omitempty"`
	Message    sarifMessage     `json:"message"`
}

type sarifDescriptor struct {
	ID string `json:"id"`
}

type sarifCollector struct {
	toolVersion string
	rules       map[string]sarifRule
	results     []sarifResult
}

func newSARIFCollector(toolVersion string) *sarifCollector {
	return &sarifCollector{
		toolVersion: strings.TrimSpace(toolVersion),
		rules:       make(map[string]sarifRule),
		results:     make([]sarifResult, 0),
	}
}

func (s *sarifCollector) addFinding(in Input, f detector.TextFinding) {
	level := sarifLevel(f.Kind)
	if _, exists := s.rules[f.RuleID]; !exists {
		s.rules[f.RuleID] = sarifRule{
			ID: f.RuleID,
			ShortDescription: sarifMessage{
				Text: sarifRuleSummary(f.Kind, f.RuleID),
			},
			FullDescription: sarifMessage{
				Text: sarifRuleFullDescription(f.Kind, f.RuleID),
			},
			Help: sarifMessage{
				Text: sarifRuleHelp(f.Kind),
			},
			DefaultConfiguration: sarifRuleConfiguration{Level: level},
			Properties: &sarifRuleProperties{
				Tags:             sarifRuleTags(f.Kind),
				SecuritySeverity: sarifRuleSecuritySeverity(f.Kind),
			},
		}
	}

	uri, commit := sarifArtifactURI(in)
	startLine := max(1, f.StartLine)
	startCol := f.StartColumn
	if f.StartRuneColumn > 0 {
		startCol = f.StartRuneColumn
	}
	startCol = max(1, startCol)
	endLine := f.EndLine
	endCol := f.EndColumn
	if f.EndRuneColumn > 0 {
		endCol = f.EndRuneColumn
	}
	if endLine > 0 && endLine < startLine {
		endLine = startLine
	}
	if endLine == startLine && endCol > 0 && endCol < startCol {
		endCol = startCol
	}

	msg := fmt.Sprintf("Detected %s matching rule %s", f.Kind, f.RuleID)
	if f.Encoded {
		msg += " (encoded source)"
	}

	props := map[string]any{
		"kind": f.Kind,
	}
	if f.Encoded {
		props["encoded"] = true
	}
	if commit != "" {
		props["commit"] = commit
	}

	s.results = append(s.results, sarifResult{
		RuleID:  f.RuleID,
		Level:   level,
		Message: sarifMessage{Text: msg},
		Locations: []sarifLocation{
			{
				PhysicalLocation: sarifPhysicalLocation{
					ArtifactLocation: sarifArtifactLocation{URI: uri},
					Region: sarifRegion{
						StartLine:   startLine,
						StartColumn: startCol,
						EndLine:     endLine,
						EndColumn:   endCol,
					},
				},
			},
		},
		PartialFingerprints: map[string]string{
			"withhold/v1": sarifFingerprint(f.RuleID, f.Kind, uri, startLine, startCol),
		},
		Properties: props,
	})
}

func (s *sarifCollector) write(w io.Writer, summary Summary, scanErrors []ScanError) error {
	ruleIDs := make([]string, 0, len(s.rules))
	for id := range s.rules {
		ruleIDs = append(ruleIDs, id)
	}
	sort.Strings(ruleIDs)
	rules := make([]sarifRule, 0, len(ruleIDs))
	for _, id := range ruleIDs {
		rules = append(rules, s.rules[id])
	}

	notifications := make([]sarifNotification, 0, len(scanErrors))
	for _, scanErr := range scanErrors {
		notifications = append(notifications, sarifNotification{
			Level:      "error",
			Descriptor: &sarifDescriptor{ID: scanErr.Code},
			Message:    sarifMessage{Text: fmt.Sprintf("%s: %s", displayPath(scanErr.Label()), scanErr.Code)},
		})
	}

	log := sarifLog{
		Schema:  sarifSchemaURL,
		Version: sarifVersion,
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           "withhold",
						Version:        s.toolVersion,
						InformationURI: sarifInfoURI,
						Rules:          rules,
					},
				},
				ColumnKind: "unicodeCodePoints",
				Results:    s.results,
				Invocations: []sarifInvocation{
					{
						ExecutionSuccessful:        summary.Complete,
						ToolExecutionNotifications: notifications,
						Properties: map[string]any{
							"inputsScanned": summary.InputsScanned,
							"filesScanned":  summary.FilesScanned,
							"findings":      summary.Findings,
							"errors":        summary.Errors,
							"errorsOmitted": max(0, summary.Errors-len(scanErrors)),
						},
					},
				},
			},
		},
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(log)
}

func sarifLevel(kind string) string {
	if kind == "secret" {
		return "error"
	}
	return "warning"
}

func sarifRuleSummary(kind, ruleID string) string {
	switch kind {
	case "secret":
		return "Secret detection rule: " + ruleID
	case "policy":
		return "Policy detection rule: " + ruleID
	default:
		return "Sensitive data detection rule: " + ruleID
	}
}

func sarifRuleFullDescription(kind, ruleID string) string {
	switch kind {
	case "secret":
		return "Detects a credential matching secret detection rule " + ruleID + " in a scanned input."
	case "policy":
		return "Detects a policy violation for rule " + ruleID + " in a scanned input."
	default:
		return "Detects sensitive data matching rule " + ruleID + " in a scanned input."
	}
}

func sarifRuleHelp(kind string) string {
	switch kind {
	case "policy":
		return "Remove the client-exposed secret from this location, rotate it if it may have been disclosed, and store it server-side with withhold so it is not exposed through a public environment prefix."
	case "secret":
		return "Remove the secret from this location, rotate it if it may have been disclosed, and store it with withhold so it never lands on disk, in logs, or in version control."
	default:
		return "Remove the sensitive value from this location and store it with withhold instead of exposing it in scanned input."
	}
}

func sarifRuleSecuritySeverity(kind string) string {
	if kind == "secret" {
		return "8.0"
	}
	return "5.0"
}

func sarifRuleTags(kind string) []string {
	if kind == "" {
		return []string{"security"}
	}
	return []string{"security", kind}
}

func sarifArtifactURI(in Input) (uri string, commit string) {
	label := in.Label()
	if in.Source == "git" {
		if sha, rel, ok := splitGitLabel(label); ok {
			return normalizeSARIFURI(rel), sha
		}
	}
	if in.Source == "stdin" || in.Source == "text" {
		return in.Source, ""
	}
	return normalizeSARIFURI(label), ""
}

func normalizeSARIFURI(path string) string {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return "unknown"
	}
	if filepath.IsAbs(trimmed) {
		if rel, ok := relativizeToCWD(trimmed); ok {
			return encodeSARIFRelativePath(rel)
		}
		filePath := filepath.ToSlash(filepath.Clean(trimmed))
		if !strings.HasPrefix(filePath, "/") {
			filePath = "/" + filePath
		}
		return (&url.URL{Scheme: "file", Path: filePath}).String()
	}
	return encodeSARIFRelativePath(trimmed)
}

func relativizeToCWD(absPath string) (string, bool) {
	cwd, err := os.Getwd()
	if err != nil {
		return "", false
	}
	cleanAbs := filepath.Clean(absPath)
	if rel, err := filepath.Rel(cwd, cleanAbs); err == nil && isContainedRel(rel) {
		return rel, true
	}
	if resolvedCWD, err := filepath.EvalSymlinks(cwd); err == nil {
		if resolvedTarget, err := filepath.EvalSymlinks(filepath.Dir(cleanAbs)); err == nil {
			target := filepath.Join(resolvedTarget, filepath.Base(cleanAbs))
			if rel, err := filepath.Rel(resolvedCWD, target); err == nil && isContainedRel(rel) {
				return rel, true
			}
		}
	}
	return "", false
}

func isContainedRel(rel string) bool {
	if rel == "" || rel == "." || rel == ".." {
		return false
	}
	return !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func encodeSARIFRelativePath(path string) string {
	slash := filepath.ToSlash(path)
	for strings.HasPrefix(slash, "./") {
		slash = strings.TrimPrefix(slash, "./")
	}
	if slash == "" {
		return "unknown"
	}
	parts := strings.Split(slash, "/")
	for i, part := range parts {
		parts[i] = url.PathEscape(part)
	}
	return strings.Join(parts, "/")
}

func splitGitLabel(label string) (commit, relPath string, ok bool) {
	sha, rest, found := strings.Cut(label, ":")
	if !found || len(sha) < 7 || len(sha) > 40 || rest == "" {
		return "", "", false
	}
	for _, r := range sha {
		if !(r >= '0' && r <= '9') && !(r >= 'a' && r <= 'f') && !(r >= 'A' && r <= 'F') {
			return "", "", false
		}
	}
	return sha, rest, true
}

// sarifFingerprint is stable across git commits: it depends only on the rule,
// kind, and file location, not commit history.
func sarifFingerprint(ruleID, kind, uri string, startLine, startCol int) string {
	raw := fmt.Sprintf("v1\x00%s\x00%s\x00%s\x00%d:%d", ruleID, kind, uri, startLine, startCol)
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:16])
}
