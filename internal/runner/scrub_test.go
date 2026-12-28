package runner

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

func scrubHelperArgs() []string {
	return []string{testHelperBinary(), "-test.run=^TestScrubHelperProcess$"}
}

func scrubVars(secret string) map[string]string {
	return map[string]string{
		"GO_WANT_SCRUB_HELPER": "1",
		"HELPER_SECRET":        secret,
	}
}

func TestScrubHelperProcess(t *testing.T) {
	t.Parallel()
	if os.Getenv("GO_WANT_SCRUB_HELPER") != "1" {
		return
	}
	secret := os.Getenv("HELPER_SECRET")
	fmt.Fprintln(os.Stdout, "out:"+secret)
	fmt.Fprintln(os.Stderr, "err:"+secret)
	os.Exit(0)
}

func TestRunScrubsSecretsFromStdoutAndStderr(t *testing.T) {
	t.Parallel()
	secret := "sk_live_super_secret_value_123456"
	var stdout, stderr bytes.Buffer
	result, err := Run(context.Background(), scrubHelperArgs(), Options{
		Vars: scrubVars(secret),
		ScrubSecrets: []ScrubSecret{
			{Name: "EMPTY", Value: ""},
			{Name: "SHORT", Value: "on"},
			{Name: "API_KEY", Value: secret},
		},
		Stdout: &stdout,
		Stderr: &stderr,
	})
	if err != nil || result.ExitCode != 0 {
		t.Fatalf("Run() = %+v, %v; stdout=%q stderr=%q", result, err, stdout.String(), stderr.String())
	}
	for name, output := range map[string]string{"stdout": stdout.String(), "stderr": stderr.String()} {
		if strings.Contains(output, secret) {
			t.Fatalf("%s leaked secret: %q", name, output)
		}
		if !strings.Contains(output, "[WITHHELD:API_KEY]") {
			t.Fatalf("%s missing placeholder: %q", name, output)
		}
	}
}

func TestRunDisableRedactionPassesRawOutput(t *testing.T) {
	t.Parallel()
	secret := "sk_live_super_secret_value_123456"
	var stdout, stderr bytes.Buffer
	result, err := Run(context.Background(), scrubHelperArgs(), Options{
		Vars:             scrubVars(secret),
		ScrubSecrets:     []ScrubSecret{{Name: "API_KEY", Value: secret}},
		DisableRedaction: true,
		Stdout:           &stdout,
		Stderr:           &stderr,
	})
	if err != nil || result.ExitCode != 0 {
		t.Fatalf("Run() = %+v, %v; stdout=%q stderr=%q", result, err, stdout.String(), stderr.String())
	}
	if stdout.String() != "out:"+secret+"\n" {
		t.Fatalf("stdout = %q, want raw secret", stdout.String())
	}
	if stderr.String() != "err:"+secret+"\n" {
		t.Fatalf("stderr = %q, want raw secret", stderr.String())
	}
	if strings.Contains(stdout.String()+stderr.String(), "[WITHHELD") {
		t.Fatal("unexpected redaction placeholder with DisableRedaction")
	}
}

func TestRunDoesNotScrubShortValues(t *testing.T) {
	t.Parallel()
	const secret = "dev"
	var stdout, stderr bytes.Buffer
	result, err := Run(context.Background(), scrubHelperArgs(), Options{
		Vars:         scrubVars(secret),
		ScrubSecrets: []ScrubSecret{{Name: "SHORT_KEY", Value: secret}, {Name: "EMPTY", Value: ""}},
		Stdout:       &stdout,
		Stderr:       &stderr,
	})
	if err != nil || result.ExitCode != 0 {
		t.Fatalf("Run() = %+v, %v; stdout=%q stderr=%q", result, err, stdout.String(), stderr.String())
	}
	if stdout.String() != "out:"+secret+"\n" {
		t.Fatalf("stdout = %q, want raw short value", stdout.String())
	}
	if stderr.String() != "err:"+secret+"\n" {
		t.Fatalf("stderr = %q, want raw short value", stderr.String())
	}
	if strings.Contains(stdout.String()+stderr.String(), "[WITHHELD") {
		t.Fatal("short value was redacted")
	}
}

func TestOutputScrubberFlushesInteractivePromptWithoutNewline(t *testing.T) {
	t.Parallel()
	scrubber := newOutputScrubber([]ScrubSecret{{Name: "API_KEY", Value: "sk_live_secret_value_123456"}})
	srcR, srcW := io.Pipe()
	dstR, dstW := io.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer dstW.Close()
		scrubber.scrub(context.Background(), srcR, dstW)
	}()

	const prompt = "Proceed? [y/N] "
	if _, err := io.WriteString(srcW, prompt); err != nil {
		t.Fatal(err)
	}

	gotCh := make(chan string, 1)
	go func() {
		buf := make([]byte, 64)
		n, _ := dstR.Read(buf)
		gotCh <- string(buf[:n])
	}()

	select {
	case got := <-gotCh:
		if got != prompt {
			t.Fatalf("got %q, want %q", got, prompt)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("interactive prompt without newline blocked waiting for flush")
	}

	_ = srcW.Close()
	<-done
}

func TestOutputScrubberRedactsMultilineAndJSONEscapedSecretAcrossChunks(t *testing.T) {
	t.Parallel()
	pemSecret := "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n-----END PRIVATE KEY-----"
	scrubber := newOutputScrubber([]ScrubSecret{{Name: "", Value: pemSecret}})
	srcR, srcW := io.Pipe()
	var dst bytes.Buffer
	done := make(chan struct{})
	go func() {
		defer close(done)
		scrubber.scrub(context.Background(), srcR, &dst)
	}()

	jsonEscaped := `-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n-----END PRIVATE KEY-----`
	full := "header\n" + pemSecret + "\njson=" + jsonEscaped + "\nfooter\n"
	for i := 0; i < len(full); i += 7 {
		end := i + 7
		if end > len(full) {
			end = len(full)
		}
		if _, err := io.WriteString(srcW, full[i:end]); err != nil {
			t.Fatal(err)
		}
	}
	_ = srcW.Close()
	<-done

	want := "header\n[WITHHELD]\njson=[WITHHELD]\nfooter\n"
	if dst.String() != want {
		t.Fatalf("got %q, want %q", dst.String(), want)
	}
}

func TestOutputScrubberDerivedVariantsAndDevPasswordGuard(t *testing.T) {
	t.Parallel()
	dbURL := "postgres://appuser:Sup3rS3cret!99@db.internal:5432/app"
	devURL := "postgres://postgres:postgres@localhost:5432/dev"
	scrubber := newOutputScrubber([]ScrubSecret{
		{Name: "DATABASE_URL", Value: dbURL},
		{Name: "DEV_DB", Value: devURL},
	})
	basicAuth := base64.StdEncoding.EncodeToString([]byte("appuser:Sup3rS3cret!99"))
	urlEncoded := url.QueryEscape("Sup3rS3cret!99")

	input := strings.Join([]string{
		"raw=" + dbURL,
		"pass=Sup3rS3cret!99",
		"basic=" + basicAuth,
		"enc=" + urlEncoded,
		"driver=postgresql",
	}, "\n") + "\n"

	var dst bytes.Buffer
	scrubber.scrub(context.Background(), strings.NewReader(input), &dst)
	out := dst.String()
	for _, leaked := range []string{dbURL, "Sup3rS3cret!99", basicAuth, urlEncoded} {
		if strings.Contains(out, leaked) {
			t.Fatalf("output leaked %q: %q", leaked, out)
		}
	}
	if !strings.Contains(out, "driver=postgresql\n") {
		t.Fatalf("dev postgres:postgres corrupted unrelated log word: %q", out)
	}
	if strings.Count(out, "[WITHHELD:DATABASE_URL]") != 4 {
		t.Fatalf("expected 4 [WITHHELD:DATABASE_URL] markers, got: %q", out)
	}
}
