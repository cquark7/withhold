package inspect

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"time"

	"github.com/cquark7/withhold/internal/detector"
)

const maxJWTPayloadBytes = 16 << 10

// JWTExpiryScanner wraps a Scanner and marks JWT findings whose RFC 7519 `exp`
// claim is in the past. Payload inspection stays strictly in memory and never
// exposes token bytes or claims.
type JWTExpiryScanner struct {
	Base Scanner
	Now  func() time.Time
}

func (s *JWTExpiryScanner) Inspect(ctx context.Context, data []byte) ([]detector.TextFinding, error) {
	if s == nil || s.Base == nil {
		return nil, errors.New("jwt expiry scanner requires a base scanner")
	}
	findings, err := s.Base.Inspect(ctx, data)
	if err != nil || len(findings) == 0 {
		return findings, err
	}
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	current := now()
	for i := range findings {
		f := &findings[i]
		if f.Kind != "secret" || f.RuleID != "jwt" || f.Encoded {
			continue
		}
		if f.Start < 0 || f.End > len(data) || f.Start >= f.End {
			continue
		}
		if jwtExpired(data[f.Start:f.End], current) {
			f.Expired = true
		}
	}
	return findings, nil
}

func jwtExpired(span []byte, now time.Time) bool {
	// Extract the first three dot-separated segments inside the matched span.
	firstDot := bytes.IndexByte(span, '.')
	if firstDot <= 0 {
		return false
	}
	rest := span[firstDot+1:]
	secondDot := bytes.IndexByte(rest, '.')
	if secondDot <= 0 || secondDot+1 >= len(rest) {
		return false
	}
	payloadEnc := rest[:secondDot]
	if len(payloadEnc) == 0 || len(payloadEnc) > maxJWTPayloadBytes {
		return false
	}
	payload, err := base64.RawURLEncoding.DecodeString(string(payloadEnc))
	if err != nil || len(payload) == 0 {
		return false
	}
	var claims struct {
		Exp *float64 `json:"exp"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil || claims.Exp == nil {
		return false
	}
	exp := *claims.Exp
	if math.IsNaN(exp) || math.IsInf(exp, 0) || exp <= 0 || exp >= 1e18 {
		return false
	}
	return time.Unix(int64(exp), 0).Before(now)
}
