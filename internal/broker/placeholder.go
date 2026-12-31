package broker

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/cquark7/withhold/internal/policy"
	"github.com/cquark7/withhold/internal/scrub"
)

type placeholderShape int

const (
	shapeOpaque placeholderShape = iota
	shapeTemplate
	shapeURLUserinfoPassword
	shapeURLUserinfoNoPassword
	shapeURLSecretPath
	shapeJWT
)

type secretShape struct {
	kind         placeholderShape
	placeholder  string
	realUser     string
	realPass     string
	realPath     string
	realRawPath  string
	realRawQuery string
	scrubExtra   []string
}

func shapePlaceholder(s Secret, allow hostAllowlist, tok string) secretShape {
	if s.Placeholder != "" {
		return secretShape{
			kind:        shapeTemplate,
			placeholder: strings.Replace(s.Placeholder, "*", tok, 1),
		}
	}
	if shaped, ok := shapeURLPlaceholder(s.Value, allow, tok); ok {
		return shaped
	}
	if isThreePartJWT(s.Value) {
		return secretShape{
			kind:        shapeJWT,
			placeholder: jwtDummyHeader + "." + jwtDummyPayload + "." + tok,
		}
	}
	if tmpl := policy.InferVarPlaceholder(s.VarName); tmpl != "" {
		return secretShape{
			kind:        shapeTemplate,
			placeholder: strings.Replace(tmpl, "*", tok, 1),
		}
	}
	return secretShape{
		kind:        shapeOpaque,
		placeholder: tok,
	}
}

func shapeURLPlaceholder(value string, allow hostAllowlist, tok string) (secretShape, bool) {
	u, err := url.Parse(value)
	if err != nil || u == nil || u.Host == "" {
		return secretShape{}, false
	}
	urlHost := normalizeTargetHost(u.Host)
	if urlHost == "" {
		return secretShape{}, false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && !(scheme == "http" && policy.IsLoopbackHost(urlHost)) {
		return secretShape{}, false
	}
	if !allow.allows(urlHost) {
		return secretShape{}, false
	}
	if u.User != nil {
		realUser := u.User.Username()
		realPass, hasPass := u.User.Password()
		placed := *u
		if hasPass {
			placed.User = url.UserPassword("wh", tok)
			creds := realUser + ":" + realPass
			extra := make([]string, 0, 3)
			extra = append(extra, creds)
			if len(realPass) >= scrub.MinStandalonePasswordLen && realPass != realUser {
				extra = append(extra, realPass)
			}
			if len(creds) >= 4 {
				extra = append(extra, base64.StdEncoding.EncodeToString([]byte(creds)))
			}
			return secretShape{
				kind:        shapeURLUserinfoPassword,
				placeholder: placed.String(),
				realUser:    realUser,
				realPass:    realPass,
				scrubExtra:  extra,
			}, true
		}
		placed.User = url.User(tok)
		extra := make([]string, 0, 2)
		if len(realUser) >= 4 {
			extra = append(extra, realUser)
		}
		creds := realUser + ":"
		if len(creds) >= 4 {
			extra = append(extra, base64.StdEncoding.EncodeToString([]byte(creds)))
		}
		return secretShape{
			kind:        shapeURLUserinfoNoPassword,
			placeholder: placed.String(),
			realUser:    realUser,
			scrubExtra:  extra,
		}, true
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
		extra := make([]string, 0, 3)
		if len(u.Path) >= 6 && u.Path != "/" {
			extra = append(extra, u.Path)
		}
		if len(u.RawPath) >= 6 && u.RawPath != u.Path {
			extra = append(extra, u.RawPath)
		}
		if len(u.RawQuery) >= 4 {
			extra = append(extra, u.RawQuery)
		}
		return secretShape{
			kind:         shapeURLSecretPath,
			placeholder:  u.Scheme + "://" + u.Host + "/" + tok,
			realPath:     u.Path,
			realRawPath:  u.RawPath,
			realRawQuery: u.RawQuery,
			scrubExtra:   extra,
		}, true
	}
	return secretShape{}, false
}

func isThreePartJWT(value string) bool {
	parts := strings.Split(value, ".")
	if len(parts) != 3 {
		return false
	}
	for _, part := range parts {
		if !isBase64URLSegment(part) {
			return false
		}
	}
	header, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || len(header) < 2 || header[0] != '{' || header[len(header)-1] != '}' {
		return false
	}
	var obj map[string]any
	if err := json.Unmarshal(header, &obj); err != nil {
		return false
	}
	return obj != nil
}

func isBase64URLSegment(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}

func rewriteSecretPath(rawPath string, entry *secretEntry) (string, bool) {
	if entry == nil || entry.shape != shapeURLSecretPath || entry.coreToken == "" {
		return rawPath, false
	}
	return rewriteSecretPathWith(rawPath, entry.realPath, entry.coreToken)
}

func rewriteSecretPathWith(rawPath, replacement, coreToken string) (string, bool) {
	if coreToken == "" {
		return rawPath, false
	}
	needle := "/" + coreToken
	if !strings.Contains(rawPath, needle) {
		return rawPath, false
	}
	var b strings.Builder
	remaining := rawPath
	for {
		idx := strings.Index(remaining, needle)
		if idx < 0 {
			b.WriteString(remaining)
			break
		}
		b.WriteString(remaining[:idx])
		if replacement != "" && replacement != "/" {
			b.WriteString(replacement)
		}
		remaining = remaining[idx+len(needle):]
	}
	out := b.String()
	if out == "" {
		out = "/"
	}
	if !strings.HasPrefix(out, "/") {
		out = "/" + out
	}
	return out, true
}

func replacementPairs(entries []*secretEntry, transform func(string) string) []string {
	type replacement struct {
		old string
		new string
	}
	reps := make([]replacement, 0, len(entries)*4)
	add := func(old, new string) {
		if old == "" {
			return
		}
		if transform != nil {
			new = transform(new)
			if escapedOld := url.QueryEscape(old); escapedOld != old {
				reps = append(reps, replacement{old: escapedOld, new: new})
			}
		}
		reps = append(reps, replacement{old: old, new: new})
	}
	for _, entry := range entries {
		if entry == nil {
			continue
		}
		add(entry.placeholder, entry.value)
		switch entry.shape {
		case shapeURLUserinfoPassword:
			add("wh:"+entry.coreToken, entry.realUser+":"+entry.realPass)
			add(entry.coreToken, entry.realPass)
		case shapeURLUserinfoNoPassword:
			add(entry.coreToken, entry.realUser)
		}
	}
	if len(reps) == 0 {
		return nil
	}
	sort.SliceStable(reps, func(i, j int) bool {
		if len(reps[i].old) != len(reps[j].old) {
			return len(reps[i].old) > len(reps[j].old)
		}
		return reps[i].old < reps[j].old
	})
	seen := make(map[string]struct{}, len(reps))
	pairs := make([]string, 0, len(reps)*2)
	for _, rep := range reps {
		if _, ok := seen[rep.old]; ok {
			continue
		}
		seen[rep.old] = struct{}{}
		pairs = append(pairs, rep.old, rep.new)
	}
	return pairs
}

func replacePlaceholders(s string, entries []*secretEntry, transform func(string) string) (string, bool) {
	if s == "" || len(entries) == 0 {
		return s, false
	}
	pairs := replacementPairs(entries, transform)
	if len(pairs) == 0 {
		return s, false
	}
	out := strings.NewReplacer(pairs...).Replace(s)
	if out == s {
		return s, false
	}
	return out, true
}

func replacePlaceholdersBytes(data []byte, entries []*secretEntry, transform func(string) string) ([]byte, bool) {
	if len(data) == 0 || len(entries) == 0 {
		return data, false
	}
	s := string(data)
	replaced, changed := replacePlaceholders(s, entries, transform)
	if !changed {
		return data, false
	}
	return []byte(replaced), true
}

func rewriteURLPlaceholders(outReq *http.Request, injected []*secretEntry) {
	for _, entry := range injected {
		if entry.shape != shapeURLSecretPath {
			continue
		}
		origRaw := outReq.URL.RawPath
		origEscaped := outReq.URL.EscapedPath()
		if newPath, changed := rewriteSecretPath(outReq.URL.Path, entry); changed {
			outReq.URL.Path = newPath
			if entry.realRawPath != "" || origRaw != "" {
				baseRaw := origRaw
				if baseRaw == "" {
					baseRaw = origEscaped
				}
				repRaw := entry.realRawPath
				if repRaw == "" {
					repRaw = (&url.URL{Path: entry.realPath}).EscapedPath()
				}
				if newRaw, rawChanged := rewriteSecretPathWith(baseRaw, repRaw, entry.coreToken); rawChanged {
					outReq.URL.RawPath = newRaw
				} else {
					outReq.URL.RawPath = ""
				}
			} else {
				outReq.URL.RawPath = ""
			}
			if entry.realRawQuery != "" {
				if outReq.URL.RawQuery == "" {
					outReq.URL.RawQuery = entry.realRawQuery
				} else {
					outReq.URL.RawQuery = entry.realRawQuery + "&" + outReq.URL.RawQuery
				}
			}
		}
	}
	if newPath, changed := replacePlaceholders(outReq.URL.Path, injected, nil); changed {
		outReq.URL.Path = newPath
		outReq.URL.RawPath = ""
	} else if outReq.URL.RawPath != "" {
		if newRaw, changed := replacePlaceholders(outReq.URL.RawPath, injected, nil); changed {
			outReq.URL.RawPath = newRaw
		}
	}
	if newQuery, changed := replacePlaceholders(outReq.URL.RawQuery, injected, url.QueryEscape); changed {
		outReq.URL.RawQuery = newQuery
	}
}

func rewriteHeaderPlaceholders(outReq *http.Request, injected []*secretEntry, sigv4ReqPair *sigv4Pair) []string {
	var extraScrub []string
	for key, vals := range outReq.Header {
		if sigv4ReqPair != nil && strings.EqualFold(key, "Authorization") {
			continue
		}
		for i, val := range vals {
			if strings.EqualFold(key, "Authorization") {
				if decoded, ok := decodeBasicAuth(val); ok {
					if newDecoded, changed := replacePlaceholders(decoded, injected, nil); changed {
						encoded := base64.StdEncoding.EncodeToString([]byte(newDecoded))
						vals[i] = "Basic " + encoded
						if len(encoded) >= 4 {
							extraScrub = append(extraScrub, encoded)
						}
						continue
					}
				}
			}
			if newVal, changed := replacePlaceholders(val, injected, nil); changed {
				vals[i] = newVal
			}
		}
	}
	return extraScrub
}

func buildSecretEntries(secrets []Secret, policies []secretPolicy) ([]*secretEntry, map[string]*secretEntry, map[string]*secretEntry, error) {
	sigv4Shapes := sigv4AccessKeyShapeInfo(secrets)
	byPlaceholder := make(map[string]*secretEntry, len(secrets))
	byVar := make(map[string]*secretEntry, len(secrets))
	entries := make([]*secretEntry, 0, len(secrets))
	usedTokens := make(map[string]struct{}, len(secrets))
	for i, s := range secrets {
		var (
			token    string
			envValue string
			shaped   secretShape
		)
		hasSession, isSigV4AK := sigv4Shapes[s.VarName]
		for {
			if isSigV4AK && s.Placeholder == "" {
				akPlaceholder, err := randomSigV4AccessKeyPlaceholder(hasSession)
				if err != nil {
					return nil, nil, nil, fmt.Errorf("broker: generate placeholder: %w", err)
				}
				if _, used := usedTokens[akPlaceholder]; used {
					continue
				}
				if _, exists := byPlaceholder[akPlaceholder]; exists {
					continue
				}
				usedTokens[akPlaceholder] = struct{}{}
				token = akPlaceholder
				envValue = akPlaceholder
				shaped = secretShape{kind: shapeOpaque, placeholder: akPlaceholder}
				break
			}
			raw, err := randomHex(16)
			if err != nil {
				return nil, nil, nil, fmt.Errorf("broker: generate placeholder: %w", err)
			}
			token = placeholderPrefix + raw
			if _, used := usedTokens[token]; used {
				continue
			}
			shaped = shapePlaceholder(s, policies[i].allow, token)
			if _, exists := byPlaceholder[shaped.placeholder]; exists {
				continue
			}
			usedTokens[token] = struct{}{}
			envValue = shaped.placeholder
			break
		}
		entry := &secretEntry{
			varName:        s.VarName,
			value:          s.Value,
			coreToken:      token,
			coreBytes:      []byte(token),
			placeholder:    envValue,
			phBytes:        []byte(envValue),
			shape:          shaped.kind,
			realUser:       shaped.realUser,
			realPass:       shaped.realPass,
			realPath:       shaped.realPath,
			realRawPath:    shaped.realRawPath,
			realRawQuery:   shaped.realRawQuery,
			scrubExtra:     shaped.scrubExtra,
			allow:          policies[i].allow,
			allowMethods:   policies[i].allowMethods,
			allowPaths:     policies[i].allowPaths,
			approve:        s.Approve,
			approveMethods: policies[i].approveMethods,
		}
		byPlaceholder[envValue] = entry
		byVar[s.VarName] = entry
		entries = append(entries, entry)
	}
	sortEntries(entries)
	return entries, byPlaceholder, byVar, nil
}
