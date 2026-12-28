package runner

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const ephemeralTestContent = `{"type":"service_account","private_key":"-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----\n"}`

func ephemeralHelperArgs() []string {
	return []string{testHelperBinary(), "-test.run=^TestEphemeralHelperProcess$"}
}

func ephemeralVars(mode string, exitCode int) map[string]string {
	return map[string]string{
		"GO_WANT_EPHEMERAL_HELPER": "1",
		"HELPER_MODE":              mode,
		"HELPER_EXIT_CODE":         strconv.Itoa(exitCode),
	}
}

func TestEphemeralHelperProcess(t *testing.T) {
	t.Parallel()
	if os.Getenv("GO_WANT_EPHEMERAL_HELPER") != "1" {
		return
	}
	path := os.Getenv("GCP_CREDENTIALS_FILE")
	if path == "" {
		fmt.Fprintln(os.Stderr, "missing GCP_CREDENTIALS_FILE")
		os.Exit(125)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(125)
	}
	if string(data) != ephemeralTestContent {
		fmt.Fprintln(os.Stderr, "ephemeral file content mismatch")
		os.Exit(125)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(125)
		}
		if info.Mode().Perm() != 0600 {
			fmt.Fprintf(os.Stderr, "ephemeral file mode = %o, want 0600\n", info.Mode().Perm())
			os.Exit(125)
		}
	}
	fmt.Fprintln(os.Stdout, path)
	switch os.Getenv("HELPER_MODE") {
	case "exit":
		code, err := strconv.Atoi(os.Getenv("HELPER_EXIT_CODE"))
		if err != nil {
			code = 125
		}
		os.Exit(code)
	case "sleep":
		time.Sleep(30 * time.Second)
		os.Exit(0)
	default:
		os.Exit(0)
	}
}

func assertEphemeralCleaned(t *testing.T, path string) {
	t.Helper()
	if path == "" {
		t.Fatal("child did not report ephemeral file path")
	}
	if !filepath.IsAbs(path) {
		t.Fatalf("ephemeral path %q is not absolute", path)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("ephemeral file %q still exists (err=%v)", path, err)
	}
	varDir := filepath.Dir(path)
	runDir := filepath.Dir(varDir)
	if !strings.HasPrefix(filepath.Base(runDir), EphemeralDirPrefix) {
		t.Fatalf("ephemeral parent %q does not have prefix %q", runDir, EphemeralDirPrefix)
	}
	if _, err := os.Lstat(varDir); !os.IsNotExist(err) {
		t.Fatalf("ephemeral var directory %q still exists (err=%v)", varDir, err)
	}
	if _, err := os.Lstat(runDir); !os.IsNotExist(err) {
		t.Fatalf("ephemeral directory %q still exists (err=%v)", runDir, err)
	}
}

func TestRunMaterializesAndWipesEphemeralFileVars(t *testing.T) {
	t.Parallel()
	tempRoot := t.TempDir()
	callerVars := ephemeralVars("exit", 0)
	callerVars["APP_STAGE"] = "test"
	var stdout, stderr bytes.Buffer
	result, err := Run(context.Background(), ephemeralHelperArgs(), Options{
		Vars:     callerVars,
		FileVars: map[string]FileVar{"GCP_CREDENTIALS_FILE": {Content: []byte(ephemeralTestContent)}},
		TempRoot: tempRoot,
		Stdout:   &stdout,
		Stderr:   &stderr,
	})
	if err != nil || result.ExitCode != 0 {
		t.Fatalf("Run() = %+v, %v; stdout=%q stderr=%q", result, err, stdout.String(), stderr.String())
	}
	assertEphemeralCleaned(t, strings.TrimSpace(stdout.String()))
	if _, ok := callerVars["GCP_CREDENTIALS_FILE"]; ok {
		t.Fatal("Run mutated caller Vars with file var path")
	}
	if len(callerVars) != 4 || callerVars["APP_STAGE"] != "test" {
		t.Fatalf("caller Vars mutated: %v", callerVars)
	}
	entries, err := os.ReadDir(tempRoot)
	if err != nil {
		t.Fatalf("ReadDir(tempRoot) error = %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("tempRoot has leftover entries: %v", entries)
	}
}

func TestRunWipesEphemeralFilesOnNonZeroExit(t *testing.T) {
	t.Parallel()
	tempRoot := t.TempDir()
	var stdout, stderr bytes.Buffer
	result, err := Run(context.Background(), ephemeralHelperArgs(), Options{
		Vars:     ephemeralVars("exit", 7),
		FileVars: map[string]FileVar{"GCP_CREDENTIALS_FILE": {Content: []byte(ephemeralTestContent)}},
		TempRoot: tempRoot,
		Stdout:   &stdout,
		Stderr:   &stderr,
	})
	if err != nil {
		t.Fatalf("Run() error = %v; stderr=%q", err, stderr.String())
	}
	if result.ExitCode != 7 {
		t.Fatalf("ExitCode = %d, want 7", result.ExitCode)
	}
	assertEphemeralCleaned(t, strings.TrimSpace(stdout.String()))
}

type lockedBuffer struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	ready chan struct{}
	once  sync.Once
}

func newLockedBuffer() *lockedBuffer {
	return &lockedBuffer{ready: make(chan struct{})}
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	n, err := b.buf.Write(p)
	b.mu.Unlock()
	if n > 0 {
		b.once.Do(func() { close(b.ready) })
	}
	return n, err
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestRunWipesEphemeralFilesOnContextCancel(t *testing.T) {
	t.Parallel()
	tempRoot := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	stdout := newLockedBuffer()
	type outcome struct {
		result Result
		err    error
	}
	done := make(chan outcome, 1)
	go func() {
		result, err := Run(ctx, ephemeralHelperArgs(), Options{
			Vars:     ephemeralVars("sleep", 0),
			FileVars: map[string]FileVar{"GCP_CREDENTIALS_FILE": {Content: []byte(ephemeralTestContent)}},
			TempRoot: tempRoot,
			Stdout:   stdout,
			Stderr:   io.Discard,
		})
		done <- outcome{result: result, err: err}
	}()

	select {
	case <-stdout.ready:
	case <-time.After(15 * time.Second):
		t.Fatal("helper process did not start")
	}
	cancel()

	select {
	case out := <-done:
		if out.err == nil {
			t.Fatalf("Run() error = nil after cancellation, result=%+v", out.result)
		}
		if out.result.ExitCode == 0 {
			t.Fatal("Run() ExitCode = 0 after cancellation")
		}
	case <-time.After(15 * time.Second):
		t.Fatal("Run did not return after context cancellation")
	}
	assertEphemeralCleaned(t, strings.TrimSpace(stdout.String()))
}

func TestRunRejectsUnsafeFileVarNames(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"", "A/B", `A\B`, "..", "A=B"} {
		t.Run(strconv.Quote(name), func(t *testing.T) {
			tempRoot := t.TempDir()
			result, err := Run(context.Background(), ephemeralHelperArgs(), Options{
				FileVars: map[string]FileVar{name: {Content: []byte(ephemeralTestContent)}},
				TempRoot: tempRoot,
				Stdout:   io.Discard,
				Stderr:   io.Discard,
			})
			if err == nil {
				t.Fatalf("Run() error = nil, want validation error; result=%+v", result)
			}
			if result.ExitCode == 0 {
				t.Fatalf("Run() ExitCode = 0, want non-zero")
			}
			entries, readErr := os.ReadDir(tempRoot)
			if readErr != nil {
				t.Fatalf("ReadDir(tempRoot) error = %v", readErr)
			}
			if len(entries) != 0 {
				t.Fatalf("invalid file var created temp entries: %v", entries)
			}
		})
	}
}

func TestFindOrphanedRunDirs(t *testing.T) {
	t.Parallel()
	tempRoot := t.TempDir()
	stale1 := filepath.Join(tempRoot, EphemeralDirPrefix+"stale-a")
	stale2 := filepath.Join(tempRoot, EphemeralDirPrefix+"stale-b")
	fresh := filepath.Join(tempRoot, EphemeralDirPrefix+"fresh")
	unrelated := filepath.Join(tempRoot, "unrelated-stale")
	for _, dir := range []string{stale1, stale2, fresh, unrelated} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatalf("Mkdir(%q) error = %v", dir, err)
		}
	}
	if err := os.WriteFile(filepath.Join(stale1, "secret"), []byte("secret-bytes"), 0600); err != nil {
		t.Fatalf("WriteFile error = %v", err)
	}
	old := time.Now().Add(-2 * time.Hour)
	for _, dir := range []string{stale1, stale2, unrelated} {
		if err := os.Chtimes(dir, old, old); err != nil {
			t.Fatalf("Chtimes(%q) error = %v", dir, err)
		}
	}

	found, err := FindOrphanedRunDirs(tempRoot, time.Hour)
	if err != nil {
		t.Fatalf("FindOrphanedRunDirs() error = %v", err)
	}
	want := []string{stale1, stale2}
	if strings.Join(found, "\n") != strings.Join(want, "\n") {
		t.Fatalf("FindOrphanedRunDirs() = %v, want %v", found, want)
	}
	for _, dir := range []string{fresh, unrelated} {
		if _, err := os.Lstat(dir); err != nil {
			t.Fatalf("preserved dir %q missing: %v", dir, err)
		}
	}
}

func TestMaterializeFileVarsPreservesFilenamesWithoutClobbering(t *testing.T) {
	t.Parallel()
	tempRoot := t.TempDir()
	binContent := []byte{0x30, 0x82, 0x00, 0xff, 0x01, 0x02}
	runDir, vars, err := materializeFileVars(map[string]FileVar{
		"GCP_A":      {Filename: "credentials.json", Content: []byte(`{"account":"a"}`)},
		"GCP_B":      {Filename: "credentials.json", Content: []byte(`{"account":"b"}`)},
		"APPLE_CERT": {Filename: "AuthKey_ABC123.p12", Content: binContent},
	}, nil, tempRoot)
	if err != nil {
		t.Fatalf("materializeFileVars: %v", err)
	}
	defer wipeEphemeralDir(runDir)

	if filepath.Base(vars["GCP_A"]) != "credentials.json" || filepath.Base(vars["GCP_B"]) != "credentials.json" {
		t.Fatalf("unexpected basenames: A=%q B=%q", vars["GCP_A"], vars["GCP_B"])
	}
	if vars["GCP_A"] == vars["GCP_B"] {
		t.Fatalf("two vars sharing filename collided at %q", vars["GCP_A"])
	}
	if filepath.Base(vars["APPLE_CERT"]) != "AuthKey_ABC123.p12" {
		t.Fatalf("APPLE_CERT path = %q, want basename AuthKey_ABC123.p12", vars["APPLE_CERT"])
	}
	gotA, err := os.ReadFile(vars["GCP_A"])
	if err != nil || string(gotA) != `{"account":"a"}` {
		t.Fatalf("GCP_A content = %q, err=%v", gotA, err)
	}
	gotB, err := os.ReadFile(vars["GCP_B"])
	if err != nil || string(gotB) != `{"account":"b"}` {
		t.Fatalf("GCP_B content = %q, err=%v", gotB, err)
	}
	gotBin, err := os.ReadFile(vars["APPLE_CERT"])
	if err != nil || !bytes.Equal(gotBin, binContent) {
		t.Fatalf("APPLE_CERT binary mismatch: got %x want %x (err=%v)", gotBin, binContent, err)
	}

	wipeEphemeralDir(runDir)
	if _, err := os.Lstat(runDir); !os.IsNotExist(err) {
		t.Fatalf("runDir %q still exists after wipe", runDir)
	}
}

func TestMaterializeFileVarsRejectsUnsafeFilenames(t *testing.T) {
	t.Parallel()
	for _, bad := range []string{"../evil.pem", "sub/key.p8", `sub\key.p8`, "..", ".", "a b.pem", "key\x00.p8", "C:key.p8"} {
		tempRoot := t.TempDir()
		_, _, err := materializeFileVars(map[string]FileVar{
			"KEY": {Filename: bad, Content: []byte("data")},
		}, nil, tempRoot)
		if err == nil {
			t.Errorf("materializeFileVars accepted unsafe filename %q", bad)
		}
	}
}
