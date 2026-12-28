// Package scrub derives encoded representations of secret values so output
// and response scrubbers catch common URL, Base64, JSON, and connection-URL
// leaks without introducing false positives on short tokens or dev defaults.
package scrub

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
)

const (
	// MinPatternLen is the minimum length of any secret or derived pattern
	// eligible for scrubbing.
	MinPatternLen = 4

	// MinStandalonePasswordLen is the minimum length for scrubbing a URL
	// password independently of its username:password pair.
	MinStandalonePasswordLen = 8

	// MaxDerivedVariantBytes caps values for which derived encodings are
	// generated; larger values still match literally without blowing up pattern
	// tables or streaming lookahead.
	MaxDerivedVariantBytes = 8 * 1024
)

// Variants returns unique, non-empty representations of value suitable for
// scrubbing (literal plus URL-escaped, Base64, JSON-escaped, and connection-URL
// credential sub-components). Values shorter than MinPatternLen return nil.
func Variants(value string) []string {
	if len(value) < MinPatternLen {
		return nil
	}
	if len(value) > MaxDerivedVariantBytes {
		return []string{value}
	}

	seen := make(map[string]struct{}, 12)
	out := make([]string, 0, 12)
	add := func(s string) {
		if len(s) < MinPatternLen {
			return
		}
		if _, ok := seen[s]; ok {
			return
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}

	addEncodings := func(raw string) {
		add(raw)
		if escaped := url.QueryEscape(raw); escaped != raw {
			add(escaped)
		}
		if escaped := url.PathEscape(raw); escaped != raw {
			add(escaped)
		}
		add(base64.StdEncoding.EncodeToString([]byte(raw)))
		add(base64.RawURLEncoding.EncodeToString([]byte(raw)))
		addJSONEscapes(raw, add)
	}

	addEncodings(value)

	if u, err := url.Parse(value); err == nil && u.Scheme != "" && u.Host != "" && u.User != nil {
		realUser := u.User.Username()
		if realPass, hasPass := u.User.Password(); hasPass {
			userPass := realUser + ":" + realPass
			if len(userPass) >= MinPatternLen {
				add(userPass)
				add(base64.StdEncoding.EncodeToString([]byte(userPass)))
				add(base64.RawURLEncoding.EncodeToString([]byte(userPass)))
			}
			if encodedUserPass := u.User.String(); encodedUserPass != userPass && len(encodedUserPass) >= MinPatternLen {
				add(encodedUserPass)
				add(base64.StdEncoding.EncodeToString([]byte(encodedUserPass)))
			}
			if len(realPass) >= MinStandalonePasswordLen && realPass != realUser {
				addEncodings(realPass)
			}
			if rawPass := rawURLPassword(value); rawPass != "" && rawPass != realPass && len(rawPass) >= MinStandalonePasswordLen && rawPass != realUser {
				addEncodings(rawPass)
			}
			if colon := strings.IndexByte(u.User.String(), ':'); colon >= 0 {
				encPass := u.User.String()[colon+1:]
				if encPass != realPass && len(encPass) >= MinStandalonePasswordLen && encPass != realUser {
					addEncodings(encPass)
				}
			}
		}
	}

	return out
}

func rawURLPassword(rawURL string) string {
	schemeEnd := strings.Index(rawURL, "://")
	if schemeEnd < 0 {
		return ""
	}
	rest := rawURL[schemeEnd+3:]
	authEnd := strings.IndexAny(rest, "/?#")
	authority := rest
	if authEnd >= 0 {
		authority = rest[:authEnd]
	}
	at := strings.LastIndexByte(authority, '@')
	if at < 0 {
		return ""
	}
	userinfo := authority[:at]
	colon := strings.IndexByte(userinfo, ':')
	if colon < 0 {
		return ""
	}
	return userinfo[colon+1:]
}

func addJSONEscapes(raw string, add func(string)) {
	addJSON := func(jsonStr string) {
		if jsonStr != raw {
			add(jsonStr)
		}
		if strings.Contains(jsonStr, "/") {
			add(strings.ReplaceAll(jsonStr, "/", `\/`))
		}
	}
	if encoded, err := json.Marshal(raw); err == nil && len(encoded) >= 6 {
		addJSON(string(encoded[1 : len(encoded)-1]))
	}
	var noHTMLBuf bytes.Buffer
	noHTMLEnc := json.NewEncoder(&noHTMLBuf)
	noHTMLEnc.SetEscapeHTML(false)
	if err := noHTMLEnc.Encode(raw); err == nil {
		trimmed := bytes.TrimSuffix(noHTMLBuf.Bytes(), []byte("\n"))
		if len(trimmed) >= 6 {
			addJSON(string(trimmed[1 : len(trimmed)-1]))
		}
	}
}
