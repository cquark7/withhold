package trust

import (
	"fmt"
	"slices"
	"sort"
	"strings"
)

// Change describes one deterministic, value-free security difference between
// two trust snapshots.
type Change struct {
	Kind   string `json:"kind"`            // "added" | "removed" | "changed"
	Scope  string `json:"scope"`           // "project" | "profile" | "secret" | "var"
	Name   string `json:"name,omitempty"`  // profile or variable name
	Field  string `json:"field,omitempty"` // changed field name when applicable
	Detail string `json:"detail"`          // human-readable value-free summary
}

// Prefix returns the single-character diff marker (+, -, ~) for c.Kind.
func (c Change) Prefix() string {
	switch c.Kind {
	case "added":
		return "+"
	case "removed":
		return "-"
	default:
		return "~"
	}
}

// Diff compares prev and curr security snapshots and returns a deterministic,
// value-free list of changes ordered by project -> profiles -> variables.
// Returns nil when either snapshot is nil.
func Diff(prev, curr *Snapshot) []Change {
	if prev == nil || curr == nil {
		return nil
	}
	changes := make([]Change, 0)

	if prev.Schema != curr.Schema {
		changes = append(changes, Change{
			Kind:   "changed",
			Scope:  "project",
			Field:  "schema",
			Detail: fmt.Sprintf("schema: %d -> %d", prev.Schema, curr.Schema),
		})
	}
	if prev.Project != curr.Project {
		changes = append(changes, Change{
			Kind:   "changed",
			Scope:  "project",
			Field:  "project",
			Detail: fmt.Sprintf("project: %q -> %q", prev.Project, curr.Project),
		})
	}
	if prev.DefaultProfile != curr.DefaultProfile {
		changes = append(changes, Change{
			Kind:   "changed",
			Scope:  "project",
			Field:  "default_profile",
			Detail: fmt.Sprintf("default_profile: %q -> %q", prev.DefaultProfile, curr.DefaultProfile),
		})
	}

	changes = append(changes, diffProfiles(prev.Profiles, curr.Profiles)...)
	changes = append(changes, diffVars(prev.Vars, curr.Vars)...)
	return changes
}

func diffProfiles(prevList, currList []ProfileSnapshot) []Change {
	prevMap := make(map[string]ProfileSnapshot, len(prevList))
	for _, p := range prevList {
		prevMap[p.Name] = p
	}
	currMap := make(map[string]ProfileSnapshot, len(currList))
	for _, p := range currList {
		currMap[p.Name] = p
	}
	names := unionSortedKeys(prevMap, currMap)
	changes := make([]Change, 0)
	for _, name := range names {
		oldP, hasOld := prevMap[name]
		newP, hasNew := currMap[name]
		switch {
		case !hasOld && hasNew:
			changes = append(changes, Change{
				Kind:   "added",
				Scope:  "profile",
				Name:   name,
				Detail: fmt.Sprintf("profile %s: added (%s)", name, summarizeProfileSnapshot(newP)),
			})
		case hasOld && !hasNew:
			changes = append(changes, Change{
				Kind:   "removed",
				Scope:  "profile",
				Name:   name,
				Detail: fmt.Sprintf("profile %s: removed", name),
			})
		default:
			changes = append(changes, diffProfile(oldP, newP)...)
		}
	}
	return changes
}

func diffProfile(oldP, newP ProfileSnapshot) []Change {
	name := newP.Name
	changes := make([]Change, 0)

	if oldP.Extends != newP.Extends {
		changes = append(changes, Change{
			Kind:   "changed",
			Scope:  "profile",
			Name:   name,
			Field:  "extends",
			Detail: fmt.Sprintf("profile %s: extends %s -> %s", name, quoteOrNone(oldP.Extends), quoteOrNone(newP.Extends)),
		})
	}
	if oldP.EffectiveStore != newP.EffectiveStore {
		changes = append(changes, Change{
			Kind:   "changed",
			Scope:  "profile",
			Name:   name,
			Field:  "store",
			Detail: fmt.Sprintf("profile %s: store %s -> %s", name, displayOrDefault(oldP.EffectiveStore, "default"), displayOrDefault(newP.EffectiveStore, "default")),
		})
	} else if oldP.Store != newP.Store {
		changes = append(changes, Change{
			Kind:   "changed",
			Scope:  "profile",
			Name:   name,
			Field:  "store",
			Detail: fmt.Sprintf("profile %s: declared store %s -> %s", name, displayOrDefault(oldP.Store, "inherited"), displayOrDefault(newP.Store, "inherited")),
		})
	}

	changes = append(changes, diffProfileBool(name, "fake", oldP.EffectiveFake, newP.EffectiveFake, oldP.Fake, newP.Fake)...)
	changes = append(changes, diffProfileBool(name, "proxy", oldP.EffectiveProxy, newP.EffectiveProxy, oldP.Proxy, newP.Proxy)...)
	changes = append(changes, diffProfileBool(name, "proxy_only", oldP.EffectiveProxyOnly, newP.EffectiveProxyOnly, oldP.ProxyOnly, newP.ProxyOnly)...)
	changes = append(changes, diffProfileBool(name, "strict_egress", oldP.EffectiveStrictEgress, newP.EffectiveStrictEgress, oldP.StrictEgress, newP.StrictEgress)...)
	changes = append(changes, diffStringSet("profile", name, "allow_egress", oldP.EffectiveAllowEgress, newP.EffectiveAllowEgress)...)
	if len(diffStringSet("profile", name, "allow_egress", oldP.EffectiveAllowEgress, newP.EffectiveAllowEgress)) == 0 && !slices.Equal(oldP.AllowEgress, newP.AllowEgress) {
		changes = append(changes, Change{
			Kind:   "changed",
			Scope:  "profile",
			Name:   name,
			Field:  "allow_egress",
			Detail: fmt.Sprintf("profile %s: declared allow_egress changed", name),
		})
	}
	changes = append(changes, diffProfileBool(name, "production", oldP.EffectiveProduction, newP.EffectiveProduction, oldP.Production, newP.Production)...)

	varKeys := unionSortedKeys(oldP.Vars, newP.Vars)
	for _, k := range varKeys {
		oldVal, hasOld := oldP.Vars[k]
		newVal, hasNew := newP.Vars[k]
		switch {
		case !hasOld && hasNew:
			changes = append(changes, Change{
				Kind:   "added",
				Scope:  "profile",
				Name:   name,
				Field:  "vars." + k,
				Detail: fmt.Sprintf("profile %s: vars.%s added %q", name, k, newVal),
			})
		case hasOld && !hasNew:
			changes = append(changes, Change{
				Kind:   "removed",
				Scope:  "profile",
				Name:   name,
				Field:  "vars." + k,
				Detail: fmt.Sprintf("profile %s: vars.%s removed", name, k),
			})
		case oldVal != newVal:
			changes = append(changes, Change{
				Kind:   "changed",
				Scope:  "profile",
				Name:   name,
				Field:  "vars." + k,
				Detail: fmt.Sprintf("profile %s: vars.%s %q -> %q", name, k, oldVal, newVal),
			})
		}
	}
	return changes
}

func diffProfileBool(name, field string, oldEff, newEff bool, oldDecl, newDecl *bool) []Change {
	if oldEff != newEff {
		return []Change{{
			Kind:   "changed",
			Scope:  "profile",
			Name:   name,
			Field:  field,
			Detail: fmt.Sprintf("profile %s: %s %t -> %t", name, field, oldEff, newEff),
		}}
	}
	if !equalBoolPtr(oldDecl, newDecl) {
		return []Change{{
			Kind:   "changed",
			Scope:  "profile",
			Name:   name,
			Field:  field,
			Detail: fmt.Sprintf("profile %s: declared %s %s -> %s", name, field, formatBoolPtr(oldDecl), formatBoolPtr(newDecl)),
		}}
	}
	return nil
}

func diffVars(prevList, currList []VarSnapshot) []Change {
	prevMap := make(map[string]VarSnapshot, len(prevList))
	for _, v := range prevList {
		prevMap[v.Name] = v
	}
	currMap := make(map[string]VarSnapshot, len(currList))
	for _, v := range currList {
		currMap[v.Name] = v
	}
	names := unionSortedKeys(prevMap, currMap)
	changes := make([]Change, 0)
	for _, name := range names {
		oldV, hasOld := prevMap[name]
		newV, hasNew := currMap[name]
		switch {
		case !hasOld && hasNew:
			scope := varScope(newV.Secret)
			changes = append(changes, Change{
				Kind:   "added",
				Scope:  scope,
				Name:   name,
				Detail: fmt.Sprintf("%s %s: added%s", scope, name, summarizeVarSnapshot(newV)),
			})
		case hasOld && !hasNew:
			scope := varScope(oldV.Secret)
			changes = append(changes, Change{
				Kind:   "removed",
				Scope:  scope,
				Name:   name,
				Detail: fmt.Sprintf("%s %s: removed", scope, name),
			})
		default:
			changes = append(changes, diffVar(oldV, newV)...)
		}
	}
	return changes
}

func diffVar(oldV, newV VarSnapshot) []Change {
	name := newV.Name
	scope := varScope(newV.Secret)
	changes := make([]Change, 0)

	if oldV.Secret != newV.Secret {
		changes = append(changes, Change{
			Kind:   "changed",
			Scope:  scope,
			Name:   name,
			Field:  "secret",
			Detail: fmt.Sprintf("%s: moved %s -> %s", name, varScope(oldV.Secret), scope),
		})
	}
	if oldV.Shared != newV.Shared {
		changes = append(changes, Change{
			Kind:   "changed",
			Scope:  scope,
			Name:   name,
			Field:  "shared",
			Detail: fmt.Sprintf("%s %s: shared %t -> %t", scope, name, oldV.Shared, newV.Shared),
		})
	}
	if oldV.AllowLive != newV.AllowLive {
		changes = append(changes, Change{
			Kind:   "changed",
			Scope:  scope,
			Name:   name,
			Field:  "allow_live",
			Detail: fmt.Sprintf("%s %s: allow_live %t -> %t", scope, name, oldV.AllowLive, newV.AllowLive),
		})
	}
	if oldV.Required != newV.Required {
		changes = append(changes, Change{
			Kind:   "changed",
			Scope:  scope,
			Name:   name,
			Field:  "required",
			Detail: fmt.Sprintf("%s %s: required %t -> %t", scope, name, oldV.Required, newV.Required),
		})
	}
	if oldV.Type != newV.Type {
		changes = append(changes, Change{
			Kind:   "changed",
			Scope:  scope,
			Name:   name,
			Field:  "type",
			Detail: fmt.Sprintf("%s %s: type %q -> %q", scope, name, displayOrDefault(oldV.Type, "string"), displayOrDefault(newV.Type, "string")),
		})
	}
	if oldV.Filename != newV.Filename {
		changes = append(changes, Change{
			Kind:   "changed",
			Scope:  scope,
			Name:   name,
			Field:  "filename",
			Detail: fmt.Sprintf("%s %s: filename %s -> %s", scope, name, quoteOrNone(oldV.Filename), quoteOrNone(newV.Filename)),
		})
	}
	if oldV.Default != newV.Default {
		changes = append(changes, Change{
			Kind:   "changed",
			Scope:  scope,
			Name:   name,
			Field:  "default",
			Detail: fmt.Sprintf("%s %s: default %s -> %s", scope, name, quoteOrNone(oldV.Default), quoteOrNone(newV.Default)),
		})
	}
	changes = append(changes, diffStringSet(scope, name, "allow_hosts", oldV.AllowHosts, newV.AllowHosts)...)
	changes = append(changes, diffStringSet(scope, name, "allow_methods", oldV.AllowMethods, newV.AllowMethods)...)
	changes = append(changes, diffStringSet(scope, name, "allow_paths", oldV.AllowPaths, newV.AllowPaths)...)
	if oldV.Placeholder != newV.Placeholder {
		changes = append(changes, Change{
			Kind:   "changed",
			Scope:  scope,
			Name:   name,
			Field:  "placeholder",
			Detail: fmt.Sprintf("%s %s: placeholder %s -> %s", scope, name, quoteOrNone(oldV.Placeholder), quoteOrNone(newV.Placeholder)),
		})
	}
	if oldV.Approve != newV.Approve {
		changes = append(changes, Change{
			Kind:   "changed",
			Scope:  scope,
			Name:   name,
			Field:  "approve",
			Detail: fmt.Sprintf("%s %s: approve %t -> %t", scope, name, oldV.Approve, newV.Approve),
		})
	}
	changes = append(changes, diffStringSet(scope, name, "approve_methods", oldV.ApproveMethods, newV.ApproveMethods)...)
	return changes
}

func diffStringSet(scope, name, field string, prev, curr []string) []Change {
	prevSet := make(map[string]bool, len(prev))
	for _, item := range prev {
		prevSet[item] = true
	}
	currSet := make(map[string]bool, len(curr))
	for _, item := range curr {
		currSet[item] = true
	}
	added := make([]string, 0)
	for item := range currSet {
		if !prevSet[item] {
			added = append(added, item)
		}
	}
	removed := make([]string, 0)
	for item := range prevSet {
		if !currSet[item] {
			removed = append(removed, item)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	changes := make([]Change, 0, len(added)+len(removed))
	for _, item := range added {
		changes = append(changes, Change{
			Kind:   "added",
			Scope:  scope,
			Name:   name,
			Field:  field,
			Detail: fmt.Sprintf("%s %s: %s added %q", scope, name, field, item),
		})
	}
	for _, item := range removed {
		changes = append(changes, Change{
			Kind:   "removed",
			Scope:  scope,
			Name:   name,
			Field:  field,
			Detail: fmt.Sprintf("%s %s: %s removed %q", scope, name, field, item),
		})
	}
	if len(changes) == 0 && !slices.Equal(prev, curr) {
		changes = append(changes, Change{
			Kind:   "changed",
			Scope:  scope,
			Name:   name,
			Field:  field,
			Detail: fmt.Sprintf("%s %s: %s updated", scope, name, field),
		})
	}
	return changes
}

func summarizeProfileSnapshot(p ProfileSnapshot) string {
	parts := make([]string, 0, 5)
	if p.EffectiveFake {
		parts = append(parts, "fake")
	} else {
		if p.EffectiveProduction {
			parts = append(parts, "production")
		}
		if p.EffectiveProxyOnly {
			parts = append(parts, "proxy-only")
		} else if !p.EffectiveProxy {
			parts = append(parts, "no-proxy")
		}
		if p.EffectiveStrictEgress {
			parts = append(parts, "strict-egress")
		}
		if len(p.EffectiveAllowEgress) > 0 {
			parts = append(parts, "allow_egress="+strings.Join(p.EffectiveAllowEgress, ","))
		}
		if p.EffectiveStore != "" {
			parts = append(parts, "store="+p.EffectiveStore)
		} else {
			parts = append(parts, "store=default")
		}
	}
	if p.Extends != "" {
		parts = append(parts, "extends="+p.Extends)
	}
	return strings.Join(parts, ", ")
}

func summarizeVarSnapshot(v VarSnapshot) string {
	parts := make([]string, 0, 4)
	if v.Secret {
		if len(v.AllowHosts) > 0 {
			parts = append(parts, "allow_hosts="+strings.Join(v.AllowHosts, ","))
		} else if v.Type == "file" {
			parts = append(parts, "type=file")
		} else {
			parts = append(parts, "injected")
		}
		if v.Shared {
			parts = append(parts, "shared")
		}
		if v.AllowLive {
			parts = append(parts, "allow_live")
		}
		if v.Approve {
			parts = append(parts, "approve=all")
		} else if len(v.ApproveMethods) > 0 {
			parts = append(parts, "approve_methods="+strings.Join(v.ApproveMethods, ","))
		}
	} else if v.Default != "" {
		parts = append(parts, fmt.Sprintf("default=%q", v.Default))
	}
	if len(parts) == 0 {
		return ""
	}
	return " (" + strings.Join(parts, ", ") + ")"
}

func varScope(secret bool) string {
	if secret {
		return "secret"
	}
	return "var"
}

func unionSortedKeys[V any](a, b map[string]V) []string {
	seen := make(map[string]bool, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for k := range a {
		seen[k] = true
		out = append(out, k)
	}
	for k := range b {
		if !seen[k] {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func equalBoolPtr(a, b *bool) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

func formatBoolPtr(v *bool) string {
	if v == nil {
		return "(unset)"
	}
	return fmt.Sprintf("%t", *v)
}

func displayOrDefault(val, fallback string) string {
	if val == "" {
		return fallback
	}
	return val
}

func quoteOrNone(val string) string {
	if val == "" {
		return "(none)"
	}
	return fmt.Sprintf("%q", val)
}
