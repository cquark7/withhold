package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode/utf8"

	"github.com/cquark7/withhold/internal/config"
	"github.com/cquark7/withhold/internal/inspect"
	"github.com/cquark7/withhold/internal/localstate"
	"github.com/cquark7/withhold/internal/secretstore"
	"github.com/cquark7/withhold/internal/secretstore/keychain"
	"github.com/cquark7/withhold/internal/secretstore/localvault"
	"github.com/cquark7/withhold/internal/secretstore/onepass"
	"github.com/cquark7/withhold/internal/secretstore/openbao"
)

const (
	maxSecretInputBytes          = 1 << 20
	maxOpenBaoTokenFileBytes     = 8 << 10
	binaryFileSecretPrefix       = "withhold:b64:"
	keychainIndexFilename        = "keychain-index.json"
	keychainUnavailableFreshHint = "OS keychain is unavailable in this session; for headless/WSL/SSH machines, pass '--store vault' or set 'default = \"vault\"' in config.toml (run 'withhold config --init' to create it), or use 'withhold run -p test <cmd>' for offline fakes"
)

func storeFlagSuffix(flagStore string) string {
	if flagStore == "" {
		return ""
	}
	return " --store " + flagStore
}

var (
	openVaultTTY      = openControllingTTY
	vaultReadPassword = readPasswordFromTerminal
	statusIsTerminal  = inspect.IsTerminal
	storeGOOS         = runtime.GOOS
	// vaultKDF stays zero in production binaries (selecting localvault.DefaultKDFParams).
	vaultKDF localvault.KDFParams
)

func keychainUnavailableMessage(stateDir string) string {
	if stateDir != "" && keychain.HasIndexedKeys(filepath.Join(stateDir, keychainIndexFilename)) {
		if storeGOOS == "darwin" {
			return "OS keychain is unavailable in this session, but withhold has secrets stored in keychain on this machine; unlock it ('security unlock-keychain'), migrate to vault from an unlocked session ('withhold setup --from-store keychain --store vault --all-profiles'), or use 'withhold run -p test <cmd>' for offline fakes"
		}
		return "OS keychain is unavailable in this session, but withhold has secrets stored in keychain on this machine; unlock your desktop keyring, migrate to vault from an unlocked session ('withhold setup --from-store keychain --store vault --all-profiles'), or use 'withhold run -p test <cmd>' for offline fakes"
	}
	return keychainUnavailableFreshHint
}

func formatStoreError(storeName, stateDir, action string, err error) string {
	return fmt.Sprintf("cannot %s in %s: %s", action, storeName, formatStoreDetail(storeName, stateDir, err))
}

func formatStoreDetail(storeName, stateDir string, err error) string {
	if storeName == "keychain" && errors.Is(err, keychain.ErrIndexPermissions) {
		path := filepath.Join(stateDir, keychainIndexFilename)
		if stateDir == "" {
			path = keychainIndexFilename
		}
		if storeGOOS == "windows" {
			return fmt.Sprintf("keychain key list %s must have a protected current-user ACL", path)
		}
		return fmt.Sprintf("keychain key list permissions must be private (0600); fix with: chmod 0600 %s", path)
	}
	if storeName == "keychain" && errors.Is(err, secretstore.ErrListingUnavailable) {
		path := filepath.Join(stateDir, keychainIndexFilename)
		if stateDir == "" {
			path = keychainIndexFilename
		}
		return fmt.Sprintf("no keychain key list found (%s) — created on your first keychain write; if you already stored secrets in keychain, restore it or name keys directly", path)
	}
	if storeName == "keychain" && errors.Is(err, secretstore.ErrUnavailable) {
		return keychainUnavailableMessage(stateDir)
	}
	msg := err.Error()
	for _, sentinel := range []string{secretstore.ErrUnavailable.Error(), secretstore.ErrLocked.Error()} {
		if trimmed := strings.TrimSuffix(msg, ": "+sentinel); trimmed != "" && trimmed != msg {
			msg = trimmed
		}
		if trimmed := strings.TrimPrefix(msg, sentinel+": "); trimmed != "" && trimmed != msg {
			msg = trimmed
		}
		msg = strings.ReplaceAll(msg, ": "+sentinel+": ", ": ")
	}
	if storeName != "" {
		if trimmed := strings.TrimPrefix(msg, storeName+": "); trimmed != "" && trimmed != msg {
			msg = trimmed
		}
		msg = strings.ReplaceAll(msg, "in "+storeName+": "+storeName+": ", "in "+storeName+": ")
	}
	return msg
}

func storeErrExitCode(err error) int {
	if errors.Is(err, secretstore.ErrUnavailable) || errors.Is(err, secretstore.ErrLocked) || errors.Is(err, secretstore.ErrListingUnavailable) {
		return 2
	}
	return 1
}

func vaultFileMissing(stateDir string) bool {
	_, err := os.Lstat(filepath.Join(stateDir, "vault.enc"))
	return errors.Is(err, os.ErrNotExist)
}

// encodeFileSecret stores UTF-8 text files verbatim so team stores (1Password,
// OpenBao) stay human-readable, and injectively wraps non-UTF-8/NUL binary
// files as well as UTF-8 files literally starting with "withhold:b64:".
func encodeFileSecret(raw []byte) string {
	if !utf8.Valid(raw) || bytes.IndexByte(raw, 0) >= 0 || bytes.HasPrefix(raw, []byte(binaryFileSecretPrefix)) {
		return binaryFileSecretPrefix + base64.StdEncoding.EncodeToString(raw)
	}
	return string(raw)
}

// decodeFileSecret reverses encodeFileSecret and reports whether the decoded
// payload contains non-UTF-8 or NUL bytes (so binary blobs are excluded from
// text stdout/stderr scrubbing).
func decodeFileSecret(stored string) ([]byte, bool, error) {
	if strings.HasPrefix(stored, binaryFileSecretPrefix) {
		raw, err := base64.StdEncoding.DecodeString(stored[len(binaryFileSecretPrefix):])
		if err != nil {
			return nil, false, errors.New("stored file secret has invalid base64 framing")
		}
		isBinary := !utf8.Valid(raw) || bytes.IndexByte(raw, 0) >= 0
		return raw, isBinary, nil
	}
	raw := []byte(stored)
	isBinary := !utf8.Valid(raw) || bytes.IndexByte(raw, 0) >= 0
	return raw, isBinary, nil
}

func trimOneTrailingNewline(s string) string {
	if strings.HasSuffix(s, "\r\n") {
		return s[:len(s)-2]
	}
	return strings.TrimSuffix(s, "\n")
}

func zeroBytes(b []byte) {
	clear(b)
}

// closeSecretStore releases any sensitive key material held by a store that
// implements io.Closer (such as localvault.Vault).
func closeSecretStore(s secretstore.Store) {
	if s == nil {
		return
	}
	if c, ok := s.(io.Closer); ok {
		_ = c.Close()
	}
}

func resolveStoreName(flagStore, profileStore string, cfg config.Config) string {
	if flagStore != "" {
		return flagStore
	}
	if profileStore != "" {
		return profileStore
	}
	if cfg.Stores.Default != "" {
		return cfg.Stores.Default
	}
	return "keychain"
}

func validateSecretStoreName(storeName string, diagnostics io.Writer) int {
	if config.IsValidStore(storeName) {
		return 0
	}
	fmt.Fprintf(diagnostics, "withhold: unknown secret store %q; use \"keychain\", \"vault\", \"1password\", or \"openbao\"\n", storeName)
	return 2
}

func openBaoTokenHome(getenv func(string) string) string {
	if getenv == nil {
		return ""
	}
	if storeGOOS == "windows" {
		if home := strings.TrimSpace(getenv("USERPROFILE")); home != "" {
			return home
		}
	}
	return strings.TrimSpace(getenv("HOME"))
}

// resolveOpenBaoToken returns an OpenBao token from environment variables
// (WITHHOLD_OPENBAO_TOKEN, BAO_TOKEN, VAULT_TOKEN), falling back to the
// standard CLI token file (~/.vault-token written by `bao login` and
// `bao server -dev`). Errors never echo token contents.
func resolveOpenBaoToken(getenv func(string) string) (string, error) {
	if getenv != nil {
		for _, name := range []string{"WITHHOLD_OPENBAO_TOKEN", "BAO_TOKEN", "VAULT_TOKEN"} {
			if token := strings.TrimSpace(getenv(name)); token != "" {
				if strings.ContainsAny(token, "\x00\r\n") {
					return "", fmt.Errorf("openbao token from %s contains invalid characters", name)
				}
				return token, nil
			}
		}
	}
	home := openBaoTokenHome(getenv)
	if home == "" {
		return "", nil
	}
	path := filepath.Join(home, ".vault-token")
	if err := localstate.Regular(path); err != nil {
		return "", fmt.Errorf("openbao token file %s: %w", path, err)
	}
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", fmt.Errorf("cannot read openbao token file %s", path)
	}
	raw, readErr := io.ReadAll(io.LimitReader(f, maxOpenBaoTokenFileBytes+1))
	_ = f.Close()
	if readErr != nil {
		zeroBytes(raw)
		return "", fmt.Errorf("cannot read openbao token file %s", path)
	}
	if len(raw) > maxOpenBaoTokenFileBytes {
		zeroBytes(raw)
		return "", fmt.Errorf("openbao token file %s exceeds size limit", path)
	}
	token := strings.TrimSpace(string(raw))
	zeroBytes(raw)
	if strings.ContainsAny(token, "\x00\r\n") {
		return "", fmt.Errorf("openbao token file %s contains invalid characters", path)
	}
	return token, nil
}

type storeOpener struct {
	stateDir    string
	stores      config.Stores
	stdin       *os.File
	diagnostics io.Writer
	getenv      func(string) string
	code        int
	effective   string
	errOpen     error
	opened      []secretstore.Store
}

func newStoreOpener(stateDir string, stores config.Stores, stdin *os.File, diagnostics io.Writer, getenv func(string) string, initialStore string) *storeOpener {
	return &storeOpener{
		stateDir:    stateDir,
		stores:      stores,
		stdin:       stdin,
		diagnostics: diagnostics,
		getenv:      getenv,
		effective:   initialStore,
		errOpen:     errors.New("secret store could not be opened"),
	}
}

func (o *storeOpener) open(name string) (secretstore.Store, error) {
	o.effective = name
	opened, code := openSecretStore(name, o.stateDir, o.stores, o.stdin, o.diagnostics, o.getenv, true)
	if code != 0 {
		o.code = code
		return nil, o.errOpen
	}
	o.opened = append(o.opened, opened)
	return opened, nil
}

func (o *storeOpener) Close() {
	for _, opened := range o.opened {
		closeSecretStore(opened)
	}
	o.opened = nil
}

func (o *storeOpener) reportError(err error, reportStore string, exitCode func(error) int) int {
	if o.code != 0 && errors.Is(err, o.errOpen) {
		return o.code
	}
	errStore := o.effective
	if reportStore != "" {
		errStore = reportStore
	}
	if errStore == "keychain" && errors.Is(err, secretstore.ErrUnavailable) {
		writeErrorMessage(o.diagnostics, keychainUnavailableMessage(o.stateDir))
	} else {
		writeErrorMessage(o.diagnostics, formatStoreDetail(errStore, o.stateDir, err))
	}
	return exitCode(err)
}

// openSecretStore opens the selected secret store. It never accepts a
// passphrase or token on the command line and never echoes secret material.
// When stdin is non-interactive (for example piped to --from -), vault falls
// back to the controlling terminal for the passphrase prompt.
func openSecretStore(storeName, dir string, stores config.Stores, stdin *os.File, diagnostics io.Writer, getenv func(string) string, createIfMissing bool) (secretstore.Store, int) {
	return openSecretStoreWithWriters(storeName, dir, stores, stdin, diagnostics, diagnostics, getenv, createIfMissing, true)
}

// openStatusSecretStore opens a store for read-only status overviews.
// A missing vault.enc is treated as an empty store without prompting.
// Interactive vault prompts write directly to diagnostics while open errors are
// returned in storeError. Interrupts (Ctrl-C) return exitCode 130.
func openStatusSecretStore(storeName, stateDir string, stores config.Stores, stdin *os.File, diagnostics io.Writer, getenv func(string) string, allowInteractive bool) (store secretstore.Store, storeError string, missingVault bool, exitCode int) {
	if storeName == "vault" && vaultFileMissing(stateDir) {
		return nil, "", true, 0
	}
	var errBuf bytes.Buffer
	var openCode int
	if allowInteractive && storeName == "vault" && stdin != nil && statusIsTerminal(stdin) {
		store, openCode = openSecretStoreWithWriters(storeName, stateDir, stores, stdin, diagnostics, &errBuf, getenv, false, false)
		if openCode == 130 {
			return nil, "", false, 130
		}
	} else {
		store, openCode = openSecretStoreWithWriters(storeName, stateDir, stores, nil, &errBuf, &errBuf, getenv, false, false)
	}
	if openCode != 0 {
		storeError = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(errBuf.String()), "withhold:"))
		if storeError == "" {
			storeError = fmt.Sprintf("cannot open %s store", storeName)
		}
		return nil, storeError, false, 0
	}
	return store, "", false, 0
}

func openSecretStoreWithWriters(storeName, dir string, stores config.Stores, stdin *os.File, promptW, errOut io.Writer, getenv func(string) string, createIfMissing, allowTTYFallback bool) (secretstore.Store, int) {
	switch storeName {
	case "keychain":
		return keychain.New(keychain.Options{IndexPath: filepath.Join(dir, keychainIndexFilename)}), 0
	case "vault":
		vaultPath := filepath.Join(dir, "vault.enc")
		_, statErr := os.Lstat(vaultPath)
		exists := statErr == nil

		var pass []byte
		if getenv != nil {
			if envPass := getenv("WITHHOLD_VAULT_PASSPHRASE"); envPass != "" {
				pass = []byte(envPass)
			}
		}
		if pass == nil {
			var (
				promptIn  *os.File
				promptOut io.Writer
				closeTTY  func()
			)
			if stdin != nil && statusIsTerminal(stdin) {
				promptIn = stdin
				promptOut = promptW
			} else if allowTTYFallback {
				if tty, ttyErr := openVaultTTY(); ttyErr == nil && tty != nil && tty.in != nil {
					promptIn = tty.in
					if tty.out != nil {
						promptOut = tty.out
					} else {
						promptOut = promptW
					}
					closeTTY = func() { _ = tty.Close() }
				}
			}
			if promptIn != nil {
				if closeTTY != nil {
					defer closeTTY()
				}
				if !exists && createIfMissing {
					fmt.Fprint(promptOut, "New vault passphrase: ")
				} else {
					fmt.Fprint(promptOut, "Vault passphrase: ")
				}
				entered, err := vaultReadPassword(promptIn)
				fmt.Fprintln(promptOut)
				if err != nil {
					zeroBytes(entered)
					if errors.Is(err, errTerminalInterrupted) {
						return nil, 130
					}
					fmt.Fprintln(errOut, "withhold: cannot read vault passphrase")
					return nil, 1
				}
				if len(entered) == 0 {
					zeroBytes(entered)
					fmt.Fprintln(errOut, "withhold: vault passphrase must not be empty")
					return nil, 1
				}
				pass = entered
				if !exists && createIfMissing {
					fmt.Fprint(promptOut, "Confirm vault passphrase: ")
					confirm, err := vaultReadPassword(promptIn)
					fmt.Fprintln(promptOut)
					if err != nil {
						zeroBytes(pass)
						zeroBytes(confirm)
						if errors.Is(err, errTerminalInterrupted) {
							return nil, 130
						}
						fmt.Fprintln(errOut, "withhold: cannot read vault passphrase confirmation")
						return nil, 1
					}
					mismatch := string(pass) != string(confirm)
					zeroBytes(confirm)
					if mismatch {
						zeroBytes(pass)
						fmt.Fprintln(errOut, "withhold: vault passphrases do not match")
						return nil, 1
					}
				}
			} else {
				if stdin == nil && !allowTTYFallback {
					fmt.Fprintln(errOut, "withhold: vault is locked; run interactively (without --json) or set WITHHOLD_VAULT_PASSPHRASE")
				} else {
					fmt.Fprintln(errOut, "withhold: vault requires a passphrase via interactive terminal or WITHHOLD_VAULT_PASSPHRASE")
				}
				return nil, 2
			}
		}
		if len(pass) == 0 {
			zeroBytes(pass)
			fmt.Fprintln(errOut, "withhold: vault passphrase must not be empty")
			return nil, 1
		}
		store, err := localvault.Open(localvault.Options{Path: vaultPath, Passphrase: pass, KDF: vaultKDF})
		zeroBytes(pass)
		if err != nil {
			if errors.Is(err, secretstore.ErrLocked) {
				fmt.Fprintln(errOut, "withhold: wrong vault passphrase or corrupted vault")
			} else {
				fmt.Fprintf(errOut, "withhold: cannot open vault: %v\n", err)
			}
			return nil, storeErrExitCode(err)
		}
		return store, 0
	case "1password":
		op := stores.ResolveOnePassword(getenv)
		return onepass.New(onepass.Options{Vault: op.Vault, Account: op.Account, Binary: op.Bin}), 0
	case "openbao":
		bao := stores.ResolveOpenBao(getenv)
		if strings.TrimSpace(bao.Addr) == "" {
			fmt.Fprintln(errOut, "withhold: openbao requires an address; set [stores.openbao].addr or WITHHOLD_OPENBAO_ADDR, BAO_ADDR, or VAULT_ADDR")
			return nil, 2
		}
		token, tokenErr := resolveOpenBaoToken(getenv)
		if tokenErr != nil {
			fmt.Fprintf(errOut, "withhold: %v\n", tokenErr)
			return nil, 2
		}
		if token == "" {
			fmt.Fprintln(errOut, "withhold: openbao requires a token; set WITHHOLD_OPENBAO_TOKEN, BAO_TOKEN, or VAULT_TOKEN, or run 'bao login' (~/.vault-token)")
			return nil, 2
		}
		store, err := openbao.New(openbao.Options{
			Addr:      bao.Addr,
			Token:     token,
			Namespace: bao.Namespace,
			Mount:     bao.Mount,
			Prefix:    bao.Prefix,
		})
		if err != nil {
			fmt.Fprintf(errOut, "withhold: cannot open openbao store: %s\n", formatStoreDetail("openbao", dir, err))
			return nil, 2
		}
		return store, 0
	default:
		fmt.Fprintf(errOut, "withhold: unknown secret store %q; use \"keychain\", \"vault\", \"1password\", or \"openbao\"\n", storeName)
		return nil, 2
	}
}

// readSecretInput reads a secret from a hidden terminal prompt or piped stdin.
// The value is never echoed.
func readSecretInput(key string, stdin *os.File, diagnostics io.Writer) (string, error) {
	if stdin == nil {
		return "", errors.New("no input available for secret value")
	}
	var raw []byte
	if inspect.IsTerminal(stdin) {
		fmt.Fprintf(diagnostics, "Secret value for %s: ", key)
		entered, err := readPasswordFromTerminal(stdin)
		fmt.Fprintln(diagnostics)
		if err != nil {
			zeroBytes(entered)
			if errors.Is(err, errTerminalInterrupted) {
				return "", err
			}
			return "", errors.New("cannot read secret value")
		}
		raw = entered
	} else {
		data, err := io.ReadAll(io.LimitReader(stdin, maxSecretInputBytes+1))
		if err != nil {
			zeroBytes(data)
			return "", errors.New("cannot read secret value from stdin")
		}
		if len(data) > maxSecretInputBytes {
			zeroBytes(data)
			return "", errors.New("secret value exceeds 1 MiB")
		}
		raw = data
	}
	value := string(raw)
	zeroBytes(raw)
	value = trimOneTrailingNewline(value)
	if value == "" {
		return "", errors.New("secret value must not be empty")
	}
	return value, nil
}

type interactiveFileRead struct {
	data    []byte
	skipped bool
	hitEOF  bool
	fileErr error
}

// readInteractiveFileSecret prompts once for a file path on an interactive
// terminal, cleans quotes/escapes/~, and reads the file's raw bytes. Terminal
// read errors and interrupts are returned as err; file validation/read errors
// are returned in res.fileErr so callers can retry or report cleanly.
func readInteractiveFileSecret(key, filename string, allowBlank bool, stdin *os.File, diagnostics io.Writer, getenv func(string) string) (interactiveFileRead, error) {
	if stdin == nil {
		return interactiveFileRead{}, errors.New("no input available for secret value")
	}
	switch {
	case filename != "" && allowBlank:
		fmt.Fprintf(diagnostics, "File path for %s (%s, leave blank to skip): ", key, filename)
	case allowBlank:
		fmt.Fprintf(diagnostics, "File path for %s (leave blank to skip): ", key)
	case filename != "":
		fmt.Fprintf(diagnostics, "File path for %s (%s): ", key, filename)
	default:
		fmt.Fprintf(diagnostics, "File path for %s: ", key)
	}
	line, readErr := readLineUnbuffered(stdin)
	var res interactiveFileRead
	if readErr != nil {
		if errors.Is(readErr, io.EOF) {
			res.hitEOF = true
			if !allowBlank {
				return res, io.EOF
			}
		} else {
			if errors.Is(readErr, errTerminalInterrupted) {
				return res, errTerminalInterrupted
			}
			return res, fmt.Errorf("cannot read file path for %s", key)
		}
	}
	filePath := cleanInteractiveFilePath(line, getenv)
	if filePath == "" {
		if allowBlank {
			res.skipped = true
			return res, nil
		}
		res.fileErr = errors.New("file path must not be empty")
		return res, nil
	}
	rawBytes, fileErr := readSecretBytesFromFile(filePath)
	if fileErr != nil {
		res.fileErr = fileErr
		return res, nil
	}
	res.data = rawBytes
	return res, nil
}

// readSecretFileInput reads raw bytes for a type = "file" secret from piped
// stdin. Unlike string secrets it preserves all bytes (including trailing
// newlines) so stdin and --from-file behave identically.
func readSecretFileInput(stdin *os.File) ([]byte, error) {
	if stdin == nil {
		return nil, errors.New("no input available for secret value")
	}
	raw, err := io.ReadAll(io.LimitReader(stdin, maxSecretInputBytes+1))
	if err != nil {
		zeroBytes(raw)
		return nil, errors.New("cannot read secret value from stdin")
	}
	if len(raw) > maxSecretInputBytes {
		zeroBytes(raw)
		return nil, errors.New("secret value exceeds 1 MiB")
	}
	if len(raw) == 0 {
		return nil, errors.New("secret value must not be empty")
	}
	return raw, nil
}

// readSecretBytesFromFile reads raw bytes from a regular file up to 1 MiB.
// Symlinks and non-regular files are rejected and file contents are never
// echoed in error messages.
func readSecretBytesFromFile(path string) ([]byte, error) {
	if err := localstate.Regular(path); err != nil {
		return nil, fmt.Errorf("cannot read secret file %q: %w", path, err)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read secret file %q", path)
	}
	raw, readErr := io.ReadAll(io.LimitReader(f, maxSecretInputBytes+1))
	_ = f.Close()
	if readErr != nil {
		zeroBytes(raw)
		return nil, fmt.Errorf("cannot read secret file %q", path)
	}
	if len(raw) > maxSecretInputBytes {
		zeroBytes(raw)
		return nil, errors.New("secret file exceeds 1 MiB")
	}
	if len(raw) == 0 {
		return nil, errors.New("secret file must not be empty")
	}
	return raw, nil
}

// readSecretFromFile reads a secret value from a regular file up to 1 MiB.
// Symlinks and non-regular files are rejected and file contents are never
// echoed in error messages.
func readSecretFromFile(path string, preserveTrailingNewline bool) (string, error) {
	raw, err := readSecretBytesFromFile(path)
	if err != nil {
		return "", err
	}
	value := string(raw)
	zeroBytes(raw)
	if !preserveTrailingNewline {
		value = trimOneTrailingNewline(value)
	}
	if value == "" {
		return "", errors.New("secret file must not be empty")
	}
	return value, nil
}
