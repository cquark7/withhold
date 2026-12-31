package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/cquark7/withhold/internal/localstate"
)

const maxConfigFileBytes = 1 << 20

// defaultConfigCandidates are checked in order when no explicit MCP config
// path is passed to `withhold mcp rescue`.
var defaultConfigCandidates = []string{
	".mcp.json",
	filepath.Join(".cursor", "mcp.json"),
	filepath.Join(".vscode", "mcp.json"), // legacy VS Code Local harness config
	filepath.Join(".github", "mcp.json"), // Copilot CLI workspace config
	filepath.Join(".devin", "mcp_config.json"),
	filepath.Join(".junie", "mcp", "mcp.json"),
	filepath.Join(".kiro", "settings", "mcp.json"),
	filepath.Join(".agents", "mcp_config.json"), // Antigravity workspace config
	filepath.Join(".pi", "mcp.json"),
	filepath.Join(".factory", "mcp.json"),
	filepath.Join(".gemini", "settings.json"),
	filepath.Join(".qwen", "settings.json"),
	filepath.Join(".devin", "mcp_config.local.json"),
	filepath.Join(".copilot", "mcp-config.json"),
	filepath.Join(".warp", ".mcp.json"),
	filepath.Join(".kimi-code", "mcp.json"),
}

// DiscoverConfigFiles returns relative paths to existing regular MCP config
// files in dir.
func DiscoverConfigFiles(dir string) ([]string, error) {
	found := make([]string, 0)
	for _, rel := range defaultConfigCandidates {
		full := filepath.Join(dir, rel)
		info, err := os.Lstat(full)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, fmt.Errorf("mcp: cannot inspect %q: %w", rel, err)
		}
		if !info.Mode().IsRegular() {
			continue
		}
		found = append(found, rel)
	}
	return found, nil
}

// parsedConfig preserves the top-level JSON structure of an MCP config file so
// unrelated keys and servers remain untouched when rewriting one or more server
// entries.
type parsedConfig struct {
	path       string
	mode       os.FileMode
	rootKey    string // "mcpServers" or "servers"
	rootFields map[string]json.RawMessage
	servers    map[string]map[string]json.RawMessage
}

type configServerEntry struct {
	Command     string
	Args        []string
	Env         map[string]string
	RiskyFields []string // value-free field names that may still contain credentials
}

func loadConfigFile(path string) (*parsedConfig, error) {
	if err := localstate.Regular(path); err != nil {
		return nil, fmt.Errorf("mcp: %w", err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("mcp: cannot inspect config file %q: %w", path, err)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("mcp: cannot read config file %q: %w", path, err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxConfigFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("mcp: cannot read config file %q", path)
	}
	if len(data) > maxConfigFileBytes {
		return nil, fmt.Errorf("mcp: config file %q exceeds %d bytes", path, maxConfigFileBytes)
	}

	var root map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&root); err != nil || root == nil {
		if hint := jsoncHint(data); hint != "" {
			return nil, fmt.Errorf("mcp: config file %q is not a valid JSON object: %s", path, hint)
		}
		return nil, fmt.Errorf("mcp: config file %q is not a valid JSON object", path)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("mcp: config file %q must contain one JSON object", path)
	}

	var rootKey string
	switch {
	case root["mcpServers"] != nil:
		rootKey = "mcpServers"
	case root["servers"] != nil:
		rootKey = "servers"
	default:
		return nil, fmt.Errorf("mcp: config file %q does not contain a top-level \"mcpServers\" or \"servers\" object", path)
	}

	var rawServers map[string]json.RawMessage
	if err := json.Unmarshal(root[rootKey], &rawServers); err != nil || rawServers == nil {
		return nil, fmt.Errorf("mcp: %q in %q must be a JSON object", rootKey, path)
	}

	servers := make(map[string]map[string]json.RawMessage, len(rawServers))
	for name, raw := range rawServers {
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
			return nil, fmt.Errorf("mcp: server %q in %q must be a JSON object", name, path)
		}
		servers[name] = obj
	}

	return &parsedConfig{
		path:       path,
		mode:       info.Mode().Perm(),
		rootKey:    rootKey,
		rootFields: root,
		servers:    servers,
	}, nil
}

// jsoncHint returns a value-free hint when a malformed config file appears to
// use JSONC comments or trailing commas. Standard JSON does not allow them.
func jsoncHint(data []byte) string {
	hasComment := bytes.Contains(data, []byte("//")) || bytes.Contains(data, []byte("/*"))
	hasTrailingComma := false
	for i := 0; i < len(data); i++ {
		if data[i] != ',' {
			continue
		}
		j := i + 1
		for j < len(data) && (data[j] == ' ' || data[j] == '\t' || data[j] == '\r' || data[j] == '\n') {
			j++
		}
		if j < len(data) && (data[j] == '}' || data[j] == ']') {
			hasTrailingComma = true
			break
		}
	}
	if !hasComment && !hasTrailingComma {
		return ""
	}
	return "JSON comments (//, /* */) and trailing commas are not supported in standard JSON; remove them and retry"
}

func (pc *parsedConfig) serverNames() []string {
	names := make([]string, 0, len(pc.servers))
	for name := range pc.servers {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func (pc *parsedConfig) entry(name string) (configServerEntry, error) {
	obj, ok := pc.servers[name]
	if !ok {
		return configServerEntry{}, fmt.Errorf("mcp: server %q not found in %q", name, pc.path)
	}
	entry := configServerEntry{}
	if raw, ok := obj["command"]; ok {
		if err := json.Unmarshal(raw, &entry.Command); err != nil {
			return configServerEntry{}, fmt.Errorf("mcp: server %q has invalid \"command\" field", name)
		}
	}
	for _, field := range []string{"url", "headers"} {
		if raw, ok := obj[field]; ok && hasRiskyJSONValue(raw) {
			entry.RiskyFields = append(entry.RiskyFields, field)
		}
	}
	if raw, ok := obj["args"]; ok && string(bytes.TrimSpace(raw)) != "null" {
		if err := json.Unmarshal(raw, &entry.Args); err != nil {
			return configServerEntry{}, fmt.Errorf("mcp: server %q has invalid \"args\" field", name)
		}
	}
	if raw, ok := obj["env"]; ok && string(bytes.TrimSpace(raw)) != "null" {
		var rawEnv map[string]any
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if err := dec.Decode(&rawEnv); err != nil || rawEnv == nil {
			return configServerEntry{}, fmt.Errorf("mcp: server %q has invalid \"env\" object", name)
		}
		if _, err := dec.Token(); err != io.EOF {
			return configServerEntry{}, fmt.Errorf("mcp: server %q has invalid \"env\" object", name)
		}
		entry.Env = make(map[string]string, len(rawEnv))
		for k, v := range rawEnv {
			switch val := v.(type) {
			case string:
				entry.Env[k] = val
			case json.Number:
				entry.Env[k] = val.String()
			case nil:
				entry.Env[k] = ""
			default:
				return configServerEntry{}, fmt.Errorf("mcp: server %q env %q must be a string or number", name, k)
			}
		}
	}
	if len(entry.Args) > 0 {
		entry.RiskyFields = append(entry.RiskyFields, "args")
	}
	if len(entry.Env) > 0 {
		entry.RiskyFields = append(entry.RiskyFields, "env")
	}
	return entry, nil
}

func hasRiskyJSONValue(raw json.RawMessage) bool {
	trimmed := strings.TrimSpace(string(raw))
	return trimmed != "" && trimmed != "null" && trimmed != `""` && trimmed != "{}" && trimmed != "[]"
}

func (pc *parsedConfig) setWrapped(serverName, command, registeredName string, keepEnv map[string]string) error {
	obj, ok := pc.servers[serverName]
	if !ok {
		return fmt.Errorf("mcp: server %q not found", serverName)
	}
	cmdRaw, err := json.Marshal(command)
	if err != nil {
		return err
	}
	argsRaw, err := json.Marshal([]string{"mcp", "run", registeredName})
	if err != nil {
		return err
	}
	obj["command"] = cmdRaw
	obj["args"] = argsRaw
	if len(keepEnv) > 0 {
		envRaw, err := json.Marshal(keepEnv)
		if err != nil {
			return err
		}
		obj["env"] = envRaw
	} else {
		delete(obj, "env")
	}
	pc.servers[serverName] = obj
	return nil
}

func (pc *parsedConfig) setUnwrapped(serverName string, s Server) error {
	obj, ok := pc.servers[serverName]
	if !ok {
		return fmt.Errorf("mcp: server %q not found", serverName)
	}
	cmdRaw, err := json.Marshal(s.Command)
	if err != nil {
		return err
	}
	obj["command"] = cmdRaw
	if len(s.Args) > 0 {
		argsRaw, err := json.Marshal(s.Args)
		if err != nil {
			return err
		}
		obj["args"] = argsRaw
	} else {
		delete(obj, "args")
	}
	plainEnv := make(map[string]string)
	if existing, err := pc.entry(serverName); err == nil {
		for k, v := range existing.Env {
			if ev, known := s.Env[k]; known && ev.Secret {
				continue
			}
			plainEnv[k] = v
		}
	}
	for k, ev := range s.Env {
		if !ev.Secret {
			plainEnv[k] = ev.Value
		}
	}
	if len(plainEnv) > 0 {
		envRaw, err := json.Marshal(plainEnv)
		if err != nil {
			return err
		}
		obj["env"] = envRaw
	} else {
		delete(obj, "env")
	}
	pc.servers[serverName] = obj
	return nil
}

// writeAtomically writes the updated MCP config file safely without following
// symlinks, preserving its existing file permissions.
func (pc *parsedConfig) writeAtomically() error {
	if err := localstate.Regular(pc.path); err != nil {
		return fmt.Errorf("mcp: %w", err)
	}
	serversEncoded := make(map[string]json.RawMessage, len(pc.servers))
	for name, obj := range pc.servers {
		raw, err := json.Marshal(obj)
		if err != nil {
			return fmt.Errorf("mcp: cannot encode server %q", name)
		}
		serversEncoded[name] = raw
	}
	rootServersRaw, err := json.Marshal(serversEncoded)
	if err != nil {
		return errors.New("mcp: cannot encode servers block")
	}
	pc.rootFields[pc.rootKey] = rootServersRaw
	formatted, err := json.MarshalIndent(pc.rootFields, "", "  ")
	if err != nil {
		return errors.New("mcp: cannot format config file")
	}
	formatted = append(formatted, '\n')

	dir := filepath.Dir(pc.path)
	mode := pc.mode
	if mode == 0 {
		mode = 0o600
	}
	tmp, err := os.CreateTemp(dir, ".withhold-mcp-*.tmp")
	if err != nil {
		return fmt.Errorf("mcp: cannot create temporary file for %q: %w", pc.path, err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("mcp: cannot set permissions on temporary file: %w", err)
	}
	if _, err := tmp.Write(formatted); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("mcp: cannot write config file %q: %w", pc.path, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("mcp: cannot sync config file %q: %w", pc.path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("mcp: cannot close config file %q: %w", pc.path, err)
	}
	if err := os.Rename(tmpPath, pc.path); err != nil {
		return fmt.Errorf("mcp: cannot replace config file %q: %w", pc.path, err)
	}
	cleanup = false
	return nil
}

// IsWrappedEntry reports whether an MCP server entry already invokes
// `withhold mcp run <name>` and returns the registered name when true.
func IsWrappedEntry(command string, args []string) (string, bool) {
	base := strings.ToLower(filepath.Base(strings.TrimSpace(command)))
	if base != "withhold" && base != "withhold.exe" {
		return "", false
	}
	if len(args) >= 3 && args[0] == "mcp" && args[1] == "run" && strings.TrimSpace(args[2]) != "" {
		return args[2], true
	}
	return "", false
}

// InspectConfigProtection performs a read-only, value-free check of a strict
// JSON MCP config file, reporting whether it declares any top-level MCP servers
// and how many of them are already wrapped with `withhold mcp run`.
func InspectConfigProtection(path string) (hasMCPServers bool, wrappedCount int) {
	pc, err := loadConfigFile(path)
	if err != nil || len(pc.servers) == 0 {
		return false, 0
	}
	for _, obj := range pc.servers {
		var command string
		if raw, ok := obj["command"]; ok {
			_ = json.Unmarshal(raw, &command)
		}
		var args []string
		if raw, ok := obj["args"]; ok && string(bytes.TrimSpace(raw)) != "null" {
			_ = json.Unmarshal(raw, &args)
		}
		if _, wrapped := IsWrappedEntry(command, args); wrapped {
			wrappedCount++
		}
	}
	return true, wrappedCount
}
