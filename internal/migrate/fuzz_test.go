package migrate

import (
	"bytes"
	"testing"
	"time"
)

func FuzzParseDotEnv(f *testing.F) {
	seeds := [][]byte{
		[]byte("# app config\n" +
			"APP_NAME=demo\n" +
			"PORT=3000 # inline comment\n" +
			"QUOTED=\"line\\nnext\\t\\\"quote\\\"\\\\slash\"\n" +
			"SINGLE='literal $VAR'\n" +
			"export SHELL_VAR=yes\n" +
			"export\tTABBED=1\n"),
		[]byte("CERT=\"-----BEGIN PRIVATE KEY-----\n" +
			"MIIBVQIBADANBgkqhkiG9w0\n" +
			"-----END PRIVATE KEY-----\"\n" +
			"SINGLE_MULTI='line one\n" +
			"line two'\n"),
		[]byte("HOST=db.internal\n" +
			"URL=\"postgres://app:${HOST}@db:5432/prod\"\n" +
			"LITERAL=\"\\$NOT_A_REF\"\n" +
			"CMD=$(echo should-not-run)\n" +
			"MISSING_REF=${UNSET_VAR}/path\n" +
			"BACKTICK=`uname`\n"),
		[]byte("\ufeffA=1\r\n" +
			"B=2\r\n" +
			"DUP=1\n" +
			"DUP=2\n" +
			"NOEQUALS\n" +
			"BAD-KEY=x\n" +
			"EMPTY=\n" +
			"HASH=#notcomment\n" +
			"WITH_EQUALS=a=b=c\n" +
			"UNCLOSED=\"open\n"),
		[]byte("BINARY\x00\xff\xfe=val\x00\nKEY=\"\x00\xff\xfe\"\n"),
		[]byte(""),
	}
	for _, seed := range seeds {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > maxDotEnvBytes+1 {
			// The parser rejects inputs above maxDotEnvBytes after a bounded
			// read; skip huge corpus entries so each iteration stays fast.
			return
		}
		start := time.Now()
		result, err := ParseDotEnv(bytes.NewReader(data))
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("ParseDotEnv took %v, want bounded execution", elapsed)
		}
		if err != nil {
			return
		}
		seen := make(map[string]bool, len(result.Entries))
		for _, entry := range result.Entries {
			if entry.Key == "" {
				t.Fatal("ParseDotEnv returned empty key")
			}
			if seen[entry.Key] {
				t.Fatalf("ParseDotEnv returned duplicate key %q", entry.Key)
			}
			seen[entry.Key] = true
		}

		// Strict parsing must also stay panic-free and bounded.
		start = time.Now()
		_, _ = ParseDotEnvStrict(bytes.NewReader(data))
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("strict ParseDotEnvStrict took %v, want bounded execution", elapsed)
		}
	})
}
