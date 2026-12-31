package inspect

import (
	"context"
	"encoding/base64"
	"fmt"
	"testing"
	"time"

	"github.com/cquark7/withhold/internal/detector"
)

type stubJWTScanner struct {
	findings []detector.TextFinding
}

func (s stubJWTScanner) Inspect(context.Context, []byte) ([]detector.TextFinding, error) {
	out := make([]detector.TextFinding, len(s.findings))
	copy(out, s.findings)
	return out, nil
}

func makeSyntheticJWT(payloadJSON string) string {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	pay := base64.RawURLEncoding.EncodeToString([]byte(payloadJSON))
	sig := base64.RawURLEncoding.EncodeToString([]byte("synthetic-signature-0123456789"))
	return hdr + "." + pay + "." + sig
}

func TestJWTExpiryScanner(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_750_000_000, 0)

	expiredToken := makeSyntheticJWT(fmt.Sprintf(`{"sub":"u1","exp":%d}`, now.Add(-time.Hour).Unix()))
	activeToken := makeSyntheticJWT(fmt.Sprintf(`{"sub":"u2","exp":%d}`, now.Add(time.Hour).Unix()))
	noExpToken := makeSyntheticJWT(`{"sub":"u3"}`)
	hugeExpToken := makeSyntheticJWT(`{"sub":"u4","exp":1e20}`)

	text := expiredToken + "\n" + activeToken + "\n" + noExpToken + "\n" + hugeExpToken + "\n"
	s1, e1 := 0, len(expiredToken)
	s2, e2 := e1+1, e1+1+len(activeToken)
	s3, e3 := e2+1, e2+1+len(noExpToken)
	s4, e4 := e3+1, e3+1+len(hugeExpToken)

	scanner := &JWTExpiryScanner{
		Base: stubJWTScanner{
			findings: []detector.TextFinding{
				{RuleID: "jwt", Kind: "secret", Start: s1, End: e1},
				{RuleID: "jwt", Kind: "secret", Start: s2, End: e2},
				{RuleID: "jwt", Kind: "secret", Start: s3, End: e3},
				{RuleID: "jwt", Kind: "secret", Start: s4, End: e4},
				{RuleID: "aws-access-token", Kind: "secret", Start: s1, End: e1},
			},
		},
		Now: func() time.Time { return now },
	}

	got, err := scanner.Inspect(context.Background(), []byte(text))
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if !got[0].Expired {
		t.Fatal("expected expired JWT to be marked Expired=true")
	}
	if got[1].Expired {
		t.Fatal("expected active JWT to be marked Expired=false")
	}
	if got[2].Expired {
		t.Fatal("expected JWT without exp claim to be marked Expired=false")
	}
	if got[3].Expired {
		t.Fatal("expected far-future exp=1e20 JWT to remain Expired=false (no int64 overflow)")
	}
	if got[4].Expired {
		t.Fatal("expected non-JWT finding to remain Expired=false")
	}
}

func TestJWTExpiryScannerEndToEndWithLocalScanner(t *testing.T) {
	t.Parallel()
	local, err := NewLocalScanner("medium")
	if err != nil {
		t.Fatalf("NewLocalScanner: %v", err)
	}
	defer local.Close()

	now := time.Unix(1_750_000_000, 0)
	expiredToken := makeSyntheticJWT(fmt.Sprintf(`{"sub":"user-expired","exp":%d}`, now.Add(-time.Hour).Unix()))
	activeToken := makeSyntheticJWT(fmt.Sprintf(`{"sub":"user-active","exp":%d}`, now.Add(time.Hour).Unix()))

	s := &JWTExpiryScanner{Base: local, Now: func() time.Time { return now }}
	got, err := s.Inspect(context.Background(), []byte("old="+expiredToken+"\nnew="+activeToken+"\n"))
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	var sawExpired, sawActive bool
	for _, f := range got {
		if f.RuleID != "jwt" {
			continue
		}
		if f.StartLine == 1 && f.Expired {
			sawExpired = true
		}
		if f.StartLine == 2 && !f.Expired {
			sawActive = true
		}
	}
	if !sawExpired || !sawActive {
		t.Fatalf("expected expired line 1 and active line 2 JWT findings, got %+v", got)
	}
}
