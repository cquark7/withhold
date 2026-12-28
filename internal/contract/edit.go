package contract

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/cquark7/withhold/internal/policy"
)

// ValidateAppendSecret validates that key and s can be appended as a new
// [secrets.<KEY>] declaration. When existing is non-nil, it also verifies that
// key is not already declared in [secrets] or [vars].
func ValidateAppendSecret(existing *Contract, key string, s Secret) error {
	if !varNamePattern.MatchString(key) {
		return fmt.Errorf("withhold.toml: variable %q must be uppercase letters, digits, or '_' and start with a letter or '_'", key)
	}
	if policy.IsRestrictedEnvVar(key) {
		return fmt.Errorf("withhold.toml: variable %q is a restricted system/runtime variable and cannot be declared in withhold.toml", key)
	}
	if err := validateSecret(key, s); err != nil {
		return err
	}
	if existing != nil {
		if _, ok := existing.Secrets[key]; ok {
			return fmt.Errorf("withhold.toml: variable %q is already declared in [secrets]", key)
		}
		if _, ok := existing.PlainVars[key]; ok {
			return fmt.Errorf("withhold.toml: variable %q is already declared in [vars]", key)
		}
	}
	return nil
}

// AppendSecret validates and appends a [secrets.<KEY>] declaration to the
// existing withhold.toml at path, preserving existing content, comments, and
// the file's permission mode. The key must not already be declared in
// [secrets] or [vars]. The resulting file is re-parsed and validated before
// the atomic write.
func AppendSecret(path, key string, s Secret) error {
	if err := ValidateAppendSecret(nil, key, s); err != nil {
		return err
	}
	existing, err := Load(path)
	if err != nil {
		return err
	}
	if err := ValidateAppendSecret(existing, key, s); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("withhold.toml: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("withhold.toml: refusing a non-regular local file")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return errors.New("withhold.toml: cannot read file")
	}
	var combined bytes.Buffer
	combined.Write(raw)
	if len(raw) > 0 {
		if !bytes.HasSuffix(raw, []byte("\n")) {
			combined.WriteByte('\n')
		}
		if !bytes.HasSuffix(raw, []byte("\n\n")) {
			combined.WriteByte('\n')
		}
	}
	combined.WriteString(FormatSecretBlock(key, s))
	rendered := combined.Bytes()
	if len(rendered) > maxContractBytes {
		return fmt.Errorf("withhold.toml: exceeds %d bytes", maxContractBytes)
	}
	check, err := Parse(rendered)
	if err != nil {
		return err
	}
	if _, ok := check.Secrets[key]; !ok {
		return errors.New("withhold.toml: appended declaration could not be verified")
	}
	return writeContractPreservingMode(path, info.Mode().Perm(), rendered)
}

// WriteFile atomically writes a non-secret repository contract file at path
// without following symlinks. New files use 0644 permissions (suitable for
// committed repo files and container mounts); existing files preserve their
// current permission bits. When exclusive is true, an existing target fails
// with os.ErrExist.
func WriteFile(path string, data []byte, exclusive bool) error {
	mode := os.FileMode(0o644)
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() {
			return errors.New("refusing a non-regular local file")
		}
		if exclusive {
			return os.ErrExist
		}
		if perm := info.Mode().Perm(); perm != 0 {
			mode = perm
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return writeFileAtomic(path, data, mode, exclusive)
}

func writeFileAtomic(path string, data []byte, mode os.FileMode, exclusive bool) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".withhold-*")
	if err != nil {
		return err
	}
	tempPath := f.Name()
	defer os.Remove(tempPath)
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tempPath, mode); err != nil {
		return err
	}
	if exclusive {
		return os.Link(tempPath, path)
	}
	return os.Rename(tempPath, path)
}

func writeContractPreservingMode(path string, mode os.FileMode, data []byte) error {
	if err := writeFileAtomic(path, data, mode, false); err != nil {
		return errors.New("withhold.toml: cannot write file")
	}
	return nil
}

// MergeIntoContract non-destructively appends missing profiles and variables to
// existingRaw without modifying existing comments, formatting, or declarations.
func MergeIntoContract(existingRaw []byte, existing *Contract, addProfiles []string, addVars map[string]Var) (addedProfiles []string, addedVars []string, rendered []byte, err error) {
	if existing == nil {
		return nil, nil, nil, errors.New("contract: nil contract")
	}
	if existing.Profiles == nil {
		existing.Profiles = make(map[string]Profile)
	}
	if existing.Secrets == nil {
		existing.Secrets = make(map[string]Secret)
	}
	if existing.PlainVars == nil {
		existing.PlainVars = make(map[string]PlainVar)
	}
	var additions strings.Builder
	for _, name := range orderProfileNames(addProfiles) {
		if _, ok := existing.Profiles[name]; ok {
			continue
		}
		spec, comment, err := DefaultProfileSpec(name)
		if err != nil {
			return nil, nil, nil, err
		}
		existing.Profiles[name] = spec
		addedProfiles = append(addedProfiles, name)
		writeProfileBlock(&additions, name, spec, comment)
	}
	for _, name := range sortedMapKeys(addVars) {
		if !varNamePattern.MatchString(name) {
			continue
		}
		if _, ok := existing.LookupVar(name); ok {
			continue
		}
		v := addVars[name]
		if err := validateUnifiedVar(name, v); err != nil {
			return nil, nil, nil, err
		}
		existing.SetVar(name, v)
		addedVars = append(addedVars, name)
		additions.WriteByte('\n')
		writeVarTable(&additions, name, v)
	}
	if len(addedProfiles) == 0 && len(addedVars) == 0 {
		return nil, nil, nil, nil
	}
	if err := existing.Validate(); err != nil {
		return nil, nil, nil, err
	}
	if len(existingRaw) > 0 {
		var combined bytes.Buffer
		combined.Write(existingRaw)
		if !bytes.HasSuffix(existingRaw, []byte("\n")) {
			combined.WriteByte('\n')
		}
		combined.WriteString(additions.String())
		rendered = combined.Bytes()
	} else {
		rendered, err = Render(existing)
		if err != nil {
			return nil, nil, nil, errors.New("contract: cannot render merged contract")
		}
	}
	if _, err := Parse(rendered); err != nil {
		return nil, nil, nil, errors.New("contract: merged withhold.toml is invalid")
	}
	return addedProfiles, addedVars, rendered, nil
}
