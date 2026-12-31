package inspect

import (
	"context"
	"sort"
	"strings"
)

const maxAmbientEnvValueBytes = 64 << 10

// AmbientEnvFinding is a value-free report of a secret exported in the active
// shell environment.
type AmbientEnvFinding struct {
	VarName string
	RuleID  string
}

// ScanAmbientEnv inspects KEY=VALUE environment entries strictly in memory and
// returns deterministic, value-free findings. Returns nil without scanning when
// running inside an active withhold session (WITHHOLD_RESTRICT or WITHHOLD_MODE
// set).
func ScanAmbientEnv(ctx context.Context, environ []string, scanner Scanner) ([]AmbientEnvFinding, error) {
	if scanner == nil || len(environ) == 0 {
		return nil, nil
	}
	for _, kv := range environ {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || strings.TrimSpace(v) == "" {
			continue
		}
		if strings.EqualFold(k, "WITHHOLD_RESTRICT") || strings.EqualFold(k, "WITHHOLD_MODE") {
			return nil, nil
		}
	}

	type findingKey struct {
		varName string
		ruleID  string
	}
	seen := make(map[findingKey]bool)
	var findings []AmbientEnvFinding

	for _, kv := range environ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		key, val, ok := strings.Cut(kv, "=")
		if !ok || key == "" || val == "" {
			continue
		}
		if skipAmbientEnvEntry(key, val) {
			continue
		}
		if len(val) > maxAmbientEnvValueBytes {
			continue
		}
		detected, err := scanner.Inspect(ctx, []byte(key+"="+val))
		if err != nil {
			return nil, err
		}
		for _, f := range detected {
			if f.Kind != "secret" {
				continue
			}
			fk := findingKey{varName: key, ruleID: f.RuleID}
			if seen[fk] {
				continue
			}
			seen[fk] = true
			findings = append(findings, AmbientEnvFinding{
				VarName: key,
				RuleID:  f.RuleID,
			})
		}
	}

	sort.Slice(findings, func(i, j int) bool {
		if findings[i].VarName != findings[j].VarName {
			return findings[i].VarName < findings[j].VarName
		}
		return findings[i].RuleID < findings[j].RuleID
	})
	return findings, nil
}

func skipAmbientEnvEntry(key, val string) bool {
	if strings.HasPrefix(strings.ToUpper(key), "WITHHOLD_") {
		return true
	}
	if strings.Contains(val, "wh_tok_") {
		return true
	}
	if strings.HasPrefix(val, "AKIAWH") || strings.HasPrefix(val, "ASIAWH") {
		return true
	}
	return false
}
