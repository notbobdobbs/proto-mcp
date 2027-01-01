package scripts_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

const localIdentity = "proto-mcp local signing"

const fixtureSHA1 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
const fixtureSHA1b = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
const decoySHA1 = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"

func repoRoot(t *testing.T) string {
	t.Helper()
	_, here, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(here), ".."))
}

func writeFake(t *testing.T, dir, name, body string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func fakePathEnv(t *testing.T, fakeBin string) []string {
	t.Helper()
	home := t.TempDir()
	return append(os.Environ(),
		"PATH="+fakeBin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"HOME="+home,
	)
}

func writeCertFixture(t *testing.T, dir, cn, file string) {
	t.Helper()
	key := filepath.Join(dir, file+".key")
	cert := filepath.Join(dir, file)
	cmd := exec.Command("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
		"-keyout", key, "-out", cert, "-days", "2", "-subj", "/CN="+cn)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("fixture cert %s: %v\n%s", cn, err, out)
	}
}

// fakeSecurity is a login-keychain stand-in. FAKE_KC_STATE selects:
// empty, present, half, multi, decoy. After a successful import the
// state becomes present and the imported cert SHA-1 is recorded.
func installFakes(t *testing.T, fakeBin, logFile, capture, fixtureDir string) {
	t.Helper()
	writeCertFixture(t, fixtureDir, localIdentity, "exact.pem")
	writeCertFixture(t, fixtureDir, localIdentity+" decoy", "decoy.pem")
	writeCertFixture(t, fixtureDir, "other "+localIdentity, "prefix.pem")

	writeFake(t, fakeBin, "security", `#!/bin/sh
log="${FAKE_SECURITY_LOG:?}"
capture="${FAKE_SECURITY_CAPTURE:?}"
fixtures="${FAKE_CERT_FIXTURES:?}"
state_file="${FAKE_STATE_FILE:?}"
printf '%s\n' "$*" >> "$log"

if [ ! -f "$state_file" ]; then
  printf '%s\n' "${FAKE_KC_STATE:-empty}" > "$state_file"
fi
state=$(cat "$state_file")

need_login_keychain() {
  echo "$*" | grep -F 'login.keychain-db' >/dev/null
}

emit_cert() {
  hash="$1"
  pem="$2"
  echo "SHA-1 hash: $hash"
  echo "SHA-256 hash: 00"
  echo "keychain: \"${HOME}/Library/Keychains/login.keychain-db\""
  cat "$pem"
}

cmd="$1"
shift
case "$cmd" in
  find-certificate)
    if ! need_login_keychain "$cmd $*"; then
      echo "find-certificate was not limited to the login keychain: $*" >&2
      exit 1
    fi
    case "$state" in
      present|half)
        emit_cert "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" "$fixtures/exact.pem"
        ;;
      multi)
        emit_cert "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" "$fixtures/exact.pem"
        emit_cert "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB" "$fixtures/exact.pem"
        ;;
      decoy)
        emit_cert "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC" "$fixtures/decoy.pem"
        emit_cert "DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD" "$fixtures/prefix.pem"
        ;;
      imported)
        emit_cert "$(cat "${state_file}.sha1")" "$capture/cert.pem"
        ;;
    esac
    exit 0
    ;;
  find-identity)
    if ! need_login_keychain "$cmd $*"; then
      echo "find-identity was not limited to the login keychain: $*" >&2
      exit 1
    fi
    want_valid=0
    echo "$*" | grep -q -- '-v' && want_valid=1
    # A hash that is not in the identity column must be ignored.
    echo 'note: DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD "proto-mcp local signing"'
    case "$state" in
      present)
        if [ "$want_valid" = "1" ] && [ "${FAKE_VERIFY_FAIL:-}" = "1" ]; then
          echo '     0 valid identities found'
        else
          echo '  1) AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA "proto-mcp local signing"'
          echo '     1 identities found'
        fi
        ;;
      multi)
        echo '  1) AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA "proto-mcp local signing"'
        echo '  2) BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB "proto-mcp local signing"'
        echo '     2 identities found'
        ;;
      decoy)
        echo '  1) CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC "proto-mcp local signing decoy"'
        echo '     1 identities found'
        ;;
      imported)
        hash=$(cat "${state_file}.sha1")
        if [ "$want_valid" = "1" ] && [ "${FAKE_VERIFY_FAIL:-}" = "1" ]; then
          echo '     0 valid identities found'
        else
          echo "  1) ${hash} \"proto-mcp local signing\""
          echo '     1 identities found'
        fi
        ;;
      *)
        echo '     0 identities found'
        ;;
    esac
    exit 0
    ;;
  import)
    if [ -n "${FAKE_IMPORT_SLEEP:-}" ]; then
      sleep "$FAKE_IMPORT_SLEEP"
    fi
    src="$1"
    base=$(basename "$src")
    cp "$src" "$capture/$base"
    dir=$(dirname "$src")
    prev=""
    for arg in "$@"; do
      if [ "$prev" = "-P" ]; then
        printf '%s\n' "$arg" > "$capture/p12.pass"
      fi
      prev="$arg"
    done
    if [ -f "$dir/cert.pem" ]; then
      cp "$dir/cert.pem" "$capture/cert.pem"
      openssl x509 -in "$dir/cert.pem" -noout -fingerprint -sha1 \
        | sed 's/^.*=//;s/://g' > "${state_file}.sha1"
    fi
    printf '%s\n' imported > "$state_file"
    exit 0
    ;;
  add-trusted-cert)
    exit 0
    ;;
  find-key|set-key-partition-list)
    echo "script must not call $cmd: $*" >&2
    exit 1
    ;;
  delete-certificate|delete-identity|delete-key)
    echo "script must not delete keychain items: $cmd $*" >&2
    exit 1
    ;;
  *)
    echo "unexpected security command: $cmd $*" >&2
    exit 1
    ;;
esac
`)
	writeFake(t, fakeBin, "codesign", `#!/bin/sh
if [ -n "${FAKE_CODESIGN_LOG:-}" ]; then
  printf '%s\n' "$*" >> "$FAKE_CODESIGN_LOG"
fi
if [ "${FAKE_CODESIGN_FAIL:-}" = "1" ]; then
  echo "codesign failed" >&2
  exit 1
fi
exit 0
`)
}

func runCertScript(t *testing.T, env []string) (string, error) {
	t.Helper()
	root := repoRoot(t)
	cmd := exec.Command("bash", filepath.Join(root, "scripts", "make-local-signing-cert.sh"))
	cmd.Dir = root
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestCertScriptCreatesPairedIdentity(t *testing.T) {
	fakeBin := t.TempDir()
	logFile := filepath.Join(t.TempDir(), "security.log")
	capture := t.TempDir()
	fixtures := t.TempDir()
	state := filepath.Join(t.TempDir(), "state")
	installFakes(t, fakeBin, logFile, capture, fixtures)

	tmpRoot := t.TempDir()
	env := append(fakePathEnv(t, fakeBin),
		"FAKE_SECURITY_LOG="+logFile,
		"FAKE_SECURITY_CAPTURE="+capture,
		"FAKE_CERT_FIXTURES="+fixtures,
		"FAKE_STATE_FILE="+state,
		"FAKE_KC_STATE=empty",
		"TMPDIR="+tmpRoot,
	)

	out, err := runCertScript(t, env)
	if err != nil {
		t.Fatalf("cert script failed: %v\n%s", err, out)
	}
	if strings.Contains(out, "BEGIN ") && strings.Contains(out, "PRIVATE KEY") {
		t.Fatalf("script printed private key material:\n%s", out)
	}

	logBytes, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	log := string(logBytes)
	if strings.Contains(log, "set-generic-password-partition-list") {
		t.Fatal("script used set-generic-password-partition-list")
	}
	if !strings.Contains(log, "import ") {
		t.Fatalf("expected security import, log:\n%s", log)
	}
	if !strings.Contains(log, ".p12") && !strings.Contains(log, "pkcs12") {
		t.Fatalf("expected a single PKCS#12 import, log:\n%s", log)
	}
	if !containsFlag(log, "-x") {
		t.Fatalf("import missing -x, log:\n%s", log)
	}
	if !strings.Contains(log, "-T /usr/bin/codesign") {
		t.Fatalf("import missing -T /usr/bin/codesign, log:\n%s", log)
	}
	if containsFlag(log, "-A") {
		t.Fatalf("import used -A, log:\n%s", log)
	}
	if loginPasswordFlag(log) {
		t.Fatalf("login password appeared on a command line, log:\n%s", log)
	}
	if !strings.Contains(log, "login.keychain-db") {
		t.Fatalf("operations were not scoped to the login keychain, log:\n%s", log)
	}
	if strings.Contains(log, "find-key") {
		t.Fatalf("script must not look up the private key with find-key, log:\n%s", log)
	}
	if strings.Contains(log, "set-key-partition-list") {
		t.Fatalf("script must not set a key partition list, log:\n%s", log)
	}
	if !strings.Contains(log, "find-identity") || !strings.Contains(log, "-v") {
		t.Fatalf("script must verify with find-identity -v, log:\n%s", log)
	}
	if !strings.Contains(out, "macOS may ask once whether codesign can use the proto-mcp key: click Always Allow") {
		t.Fatalf("script must warn before the interactive codesign probe, got:\n%s", out)
	}
	if strings.Contains(out, "without a prompt") {
		t.Fatalf("import banner must not claim codesign can use the key without a prompt:\n%s", out)
	}
	passBytes, err := os.ReadFile(filepath.Join(capture, "p12.pass"))
	if err != nil {
		t.Fatal("import did not capture the throwaway passphrase")
	}
	pass := strings.TrimSpace(string(passBytes))
	if pass == "" || strings.Contains(out, pass) {
		t.Fatalf("throwaway passphrase must not appear in script output")
	}

	if _, err := os.Stat(filepath.Join(capture, "cert.pem")); err != nil {
		t.Fatal("import did not capture cert.pem")
	}
	assertLocalCert(t, filepath.Join(capture, "cert.pem"))

	shaBytes, err := os.ReadFile(state + ".sha1")
	if err != nil {
		t.Fatal(err)
	}
	sha := strings.TrimSpace(string(shaBytes))
	if !strings.Contains(out, sha) {
		t.Fatalf("success output must print the identity SHA-1 %s, got:\n%s", sha, out)
	}

	leftovers, err := os.ReadDir(tmpRoot)
	if err != nil {
		t.Fatal(err)
	}
	if len(leftovers) != 0 {
		t.Fatalf("temp dir not cleaned: %v", leftovers)
	}
}

func TestCertScriptCleansUpOnSignal(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM} {
		t.Run(sig.String(), func(t *testing.T) {
			fakeBin := t.TempDir()
			logFile := filepath.Join(t.TempDir(), "security.log")
			capture := t.TempDir()
			fixtures := t.TempDir()
			state := filepath.Join(t.TempDir(), "state")
			installFakes(t, fakeBin, logFile, capture, fixtures)
			tmpRoot := t.TempDir()
			env := append(fakePathEnv(t, fakeBin),
				"FAKE_SECURITY_LOG="+logFile,
				"FAKE_SECURITY_CAPTURE="+capture,
				"FAKE_CERT_FIXTURES="+fixtures,
				"FAKE_STATE_FILE="+state,
				"FAKE_KC_STATE=empty",
				"FAKE_IMPORT_SLEEP=30",
				"TMPDIR="+tmpRoot,
			)
			root := repoRoot(t)
			cmd := exec.Command("bash", filepath.Join(root, "scripts", "make-local-signing-cert.sh"))
			cmd.Dir = root
			cmd.Env = env
			cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			deadline := time.Now().Add(15 * time.Second)
			for {
				ready := false
				if logBytes, err := os.ReadFile(logFile); err == nil && strings.Contains(string(logBytes), "import ") {
					ready = true
				}
				if ready {
					break
				}
				if time.Now().After(deadline) {
					_ = cmd.Process.Kill()
					t.Fatal("script did not reach PKCS#12 import before the signal")
				}
				time.Sleep(50 * time.Millisecond)
			}
			if err := syscall.Kill(-cmd.Process.Pid, sig); err != nil {
				t.Fatal(err)
			}
			err := cmd.Wait()
			if err == nil {
				t.Fatalf("%s must exit non-zero", sig)
			}
			leftovers, err := os.ReadDir(tmpRoot)
			if err != nil {
				t.Fatal(err)
			}
			if len(leftovers) != 0 {
				t.Fatalf("%s left temp files behind: %v", sig, leftovers)
			}
		})
	}
}

func TestCertScriptExistingIdentityPrintsSHA1(t *testing.T) {
	env, logFile := certEnv(t, "present")
	codesignLog := filepath.Join(t.TempDir(), "codesign.log")
	env = append(env, "FAKE_CODESIGN_LOG="+codesignLog)
	out, err := runCertScript(t, env)
	if err != nil {
		t.Fatalf("existing identity should exit 0: %v\n%s", err, out)
	}
	if !strings.Contains(out, fixtureSHA1) {
		t.Fatalf("expected SHA-1 %s in output:\n%s", fixtureSHA1, out)
	}
	log := readLog(t, logFile)
	if strings.Contains(log, "import ") {
		t.Fatalf("must not overwrite an existing identity:\n%s", log)
	}
	if !strings.Contains(log, "find-identity") || !strings.Contains(log, "-v") {
		t.Fatalf("existing identity path must verify with find-identity -v:\n%s", log)
	}
	cs := readLog(t, codesignLog)
	if !strings.Contains(cs, "--sign "+fixtureSHA1) {
		t.Fatalf("existing identity path must run the codesign probe, log: %s", cs)
	}
}

func TestCertScriptExistingIdentityFailedVerifyExitsNonZero(t *testing.T) {
	env, _ := certEnv(t, "present")
	env = append(env, "FAKE_VERIFY_FAIL=1")
	out, err := runCertScript(t, env)
	if err == nil {
		t.Fatalf("existing identity that fails verification must exit non-zero:\n%s", out)
	}
	if !strings.Contains(out, "delete-identity -Z ") {
		t.Fatalf("recovery must include delete-by-SHA-1:\n%s", out)
	}
	assertRecoveryOrder(t, out)
}

func TestCertScriptRerunAfterFailedVerifyExitsNonZero(t *testing.T) {
	env, _ := certEnv(t, "empty")
	env = append(env, "FAKE_VERIFY_FAIL=1")
	out, err := runCertScript(t, env)
	if err == nil {
		t.Fatalf("first run must fail verification:\n%s", out)
	}
	out, err = runCertScript(t, env)
	if err == nil {
		t.Fatalf("re-run after failed verification must exit non-zero:\n%s", out)
	}
	assertRecoveryOrder(t, out)
}

func TestCertScriptVerifyFlag(t *testing.T) {
	env, logFile := certEnv(t, "present")
	codesignLog := filepath.Join(t.TempDir(), "codesign.log")
	env = append(env, "FAKE_CODESIGN_LOG="+codesignLog)
	root := repoRoot(t)
	cmd := exec.Command("bash", filepath.Join(root, "scripts", "make-local-signing-cert.sh"), "--verify")
	cmd.Dir = root
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("--verify should succeed for a valid identity: %v\n%s", err, out)
	}
	log := readLog(t, logFile)
	if strings.Contains(log, "import ") {
		t.Fatalf("--verify must not import:\n%s", log)
	}
	if !strings.Contains(log, "find-identity") || !strings.Contains(log, "-v") {
		t.Fatalf("--verify must run find-identity -v:\n%s", log)
	}
	cs := readLog(t, codesignLog)
	if !strings.Contains(cs, "--sign "+fixtureSHA1) {
		t.Fatalf("--verify must run the codesign probe, log: %s", cs)
	}
}

func TestCertScriptExistingIdentityCodesignProbeFailureExitsNonZero(t *testing.T) {
	env, _ := certEnv(t, "present")
	env = append(env, "FAKE_CODESIGN_FAIL=1")
	out, err := runCertScript(t, env)
	if err == nil {
		t.Fatalf("existing identity codesign probe failure must exit non-zero:\n%s", out)
	}
	if !strings.Contains(out, "delete-identity -Z ") {
		t.Fatalf("recovery must include delete-by-SHA-1:\n%s", out)
	}
}

func TestCertScriptIgnoresSubstringDecoy(t *testing.T) {
	env, logFile := certEnv(t, "decoy")
	out, err := runCertScript(t, env)
	if err != nil {
		t.Fatalf("substring decoy must not count as the identity: %v\n%s", err, out)
	}
	log := readLog(t, logFile)
	if !strings.Contains(log, "import ") {
		t.Fatalf("decoy names must not skip creation:\n%s\n%s", out, log)
	}
}

func TestCertScriptHalfCreatedExitsNonZero(t *testing.T) {
	env, logFile := certEnv(t, "half")
	out, err := runCertScript(t, env)
	if err == nil {
		t.Fatalf("half-created cert must not exit 0:\n%s", out)
	}
	if !strings.Contains(out, "delete-certificate -Z ") {
		t.Fatalf("recovery must include delete-by-SHA-1:\n%s", out)
	}
	if !strings.Contains(out, "no paired private key") && !strings.Contains(out, "without") {
		t.Fatalf("recovery must explain the half-created state:\n%s", out)
	}
	log := readLog(t, logFile)
	if strings.Contains(log, "import ") || strings.Contains(log, "delete-") {
		t.Fatalf("half-created state must not import or delete:\n%s", log)
	}
}

func TestCertScriptVerifyFlagHalfCreatedExitsNonZero(t *testing.T) {
	env, logFile := certEnv(t, "half")
	root := repoRoot(t)
	cmd := exec.Command("bash", filepath.Join(root, "scripts", "make-local-signing-cert.sh"), "--verify")
	cmd.Dir = root
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("--verify with an orphan certificate must not exit 0:\n%s", out)
	}
	text := string(out)
	if !strings.Contains(text, "delete-certificate -Z ") {
		t.Fatalf("--verify half-created recovery must include delete-by-SHA-1:\n%s", text)
	}
	if !strings.Contains(text, "no paired private key") && !strings.Contains(text, "without") {
		t.Fatalf("--verify must report the half-created state:\n%s", text)
	}
	if strings.Contains(text, "no identity named") {
		t.Fatalf("--verify must not treat an orphan certificate as a missing identity:\n%s", text)
	}
	log := readLog(t, logFile)
	if strings.Contains(log, "import ") || strings.Contains(log, "delete-") {
		t.Fatalf("--verify half-created state must not import or delete:\n%s", log)
	}
}

func TestCertScriptMultipleIdentitiesRefused(t *testing.T) {
	env, logFile := certEnv(t, "multi")
	out, err := runCertScript(t, env)
	if err == nil {
		t.Fatalf("multiple identities must be refused:\n%s", out)
	}
	if !strings.Contains(out, fixtureSHA1) || !strings.Contains(out, fixtureSHA1b) {
		t.Fatalf("refusal must list both SHA-1 hashes:\n%s", out)
	}
	log := readLog(t, logFile)
	if strings.Contains(log, "import ") {
		t.Fatalf("must not import when multiple identities exist:\n%s", log)
	}
}

func TestCertScriptVerificationFailureExitsNonZero(t *testing.T) {
	env, logFile := certEnv(t, "empty")
	env = append(env, "FAKE_VERIFY_FAIL=1")
	out, err := runCertScript(t, env)
	if err == nil {
		t.Fatalf("verification failure must exit non-zero:\n%s", out)
	}
	if !strings.Contains(strings.ToLower(out), "verif") && !strings.Contains(out, "codesign") {
		t.Fatalf("verification failure must explain recovery:\n%s", out)
	}
	assertRecoveryOrder(t, out)
	_ = logFile
}

func TestCertScriptCodesignProbeFailureExitsNonZero(t *testing.T) {
	env, _ := certEnv(t, "empty")
	env = append(env, "FAKE_CODESIGN_FAIL=1")
	out, err := runCertScript(t, env)
	if err == nil {
		t.Fatalf("codesign probe failure must exit non-zero:\n%s", out)
	}
	if !strings.Contains(out, "codesign failed") {
		t.Fatalf("failed probe must print codesign stderr:\n%s", out)
	}
	if !strings.Contains(out, "delete-identity -Z ") && !strings.Contains(out, "delete-certificate -Z ") {
		t.Fatalf("create-path probe failure must include delete-by-SHA-1 recovery:\n%s", out)
	}
	assertRecoveryOrder(t, out)
}

func TestCertScriptSourceHygiene(t *testing.T) {
	root := repoRoot(t)
	src, err := os.ReadFile(filepath.Join(root, "scripts", "make-local-signing-cert.sh"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	for _, want := range []string{
		localIdentity,
		"mktemp",
		"chmod 700",
		"trap",
		"extendedKeyUsage",
		"codeSigning",
		"-x",
		"/usr/bin/codesign",
		"login.keychain-db",
		"pkcs12",
		"-passout",
		"file:",
		"SHA-1",
		"--verify",
		"umask 077",
		"INT",
		"TERM",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("cert script missing %q", want)
		}
	}
	if strings.Contains(s, "set-generic-password-partition-list") {
		t.Error("cert script must not use set-generic-password-partition-list")
	}
	if strings.Contains(s, "find-key") {
		t.Error("cert script must not look up the private key with find-key")
	}
	if strings.Contains(s, "set-key-partition-list") {
		t.Error("cert script must not set a key partition list")
	}
	if strings.Contains(s, "pass:") {
		t.Error("cert script must not put the p12 password on the openssl command line")
	}
}

func TestSignLocalMissingIdentityWarnsAndSucceeds(t *testing.T) {
	root := repoRoot(t)
	fakeBin := t.TempDir()
	logFile := filepath.Join(t.TempDir(), "security.log")
	installFakes(t, fakeBin, logFile, t.TempDir(), t.TempDir())
	bin := filepath.Join(t.TempDir(), "protonmcp")
	if err := os.WriteFile(bin, []byte("fake"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", filepath.Join(root, "scripts", "sign-local.sh"), bin, "zone.dort.protonmcp.cli")
	cmd.Dir = root
	cmd.Env = append(fakePathEnv(t, fakeBin),
		"FAKE_SECURITY_LOG="+logFile,
		"FAKE_SECURITY_CAPTURE="+t.TempDir(),
		"FAKE_CERT_FIXTURES="+t.TempDir(),
		"FAKE_STATE_FILE="+filepath.Join(t.TempDir(), "state"),
		"FAKE_KC_STATE=empty",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("missing identity must not fail the build: %v\n%s", err, out)
	}
	text := string(out)
	if !strings.Contains(text, "scripts/make-local-signing-cert.sh") {
		t.Fatalf("warning must point at the cert script, got:\n%s", text)
	}
	if !strings.Contains(text, "Do not click Always Allow for an unsigned build; each rebuild would ask again.") {
		t.Fatalf("warning must tell the owner not to Always Allow an unsigned build, got:\n%s", text)
	}
}

func TestSignLocalUsesSHA1(t *testing.T) {
	root := repoRoot(t)
	fakeBin := t.TempDir()
	logFile := filepath.Join(t.TempDir(), "security.log")
	codesignLog := filepath.Join(t.TempDir(), "codesign.log")
	installFakes(t, fakeBin, logFile, t.TempDir(), t.TempDir())
	bin := filepath.Join(t.TempDir(), "protonmcpd")
	if err := os.WriteFile(bin, []byte("fake"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", filepath.Join(root, "scripts", "sign-local.sh"), bin, "zone.dort.protonmcp.daemon")
	cmd.Dir = root
	cmd.Env = append(fakePathEnv(t, fakeBin),
		"FAKE_SECURITY_LOG="+logFile,
		"FAKE_SECURITY_CAPTURE="+t.TempDir(),
		"FAKE_CERT_FIXTURES="+t.TempDir(),
		"FAKE_STATE_FILE="+filepath.Join(t.TempDir(), "state"),
		"FAKE_KC_STATE=present",
		"FAKE_CODESIGN_LOG="+codesignLog,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("sign-local failed: %v\n%s", err, out)
	}
	log := readLog(t, codesignLog)
	if !strings.Contains(log, "--sign "+fixtureSHA1) {
		t.Fatalf("codesign must use the identity SHA-1, log: %s", log)
	}
	if strings.Contains(log, `--sign proto-mcp local signing`) {
		t.Fatalf("codesign must not sign by ambiguous name, log: %s", log)
	}
	if !strings.Contains(log, "--identifier zone.dort.protonmcp.daemon") {
		t.Fatalf("missing identifier, log: %s", log)
	}
	if strings.Contains(log, "--options=runtime") || strings.Contains(log, "--options runtime") {
		t.Errorf("local signing must not require hardened runtime: %s", log)
	}
}

func TestSignLocalMultipleIdentities(t *testing.T) {
	root := repoRoot(t)
	fakeBin := t.TempDir()
	installFakes(t, fakeBin, filepath.Join(t.TempDir(), "security.log"), t.TempDir(), t.TempDir())
	bin := filepath.Join(t.TempDir(), "protonmcp")
	if err := os.WriteFile(bin, []byte("fake"), 0o755); err != nil {
		t.Fatal(err)
	}
	env := append(fakePathEnv(t, fakeBin),
		"FAKE_SECURITY_LOG="+filepath.Join(t.TempDir(), "security.log"),
		"FAKE_SECURITY_CAPTURE="+t.TempDir(),
		"FAKE_CERT_FIXTURES="+t.TempDir(),
		"FAKE_STATE_FILE="+filepath.Join(t.TempDir(), "state"),
		"FAKE_KC_STATE=multi",
	)

	cmd := exec.Command("bash", filepath.Join(root, "scripts", "sign-local.sh"), bin, "zone.dort.protonmcp.cli")
	cmd.Dir = root
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("single-binary sign must fail when multiple identities match:\n%s", out)
	}

	cmd = exec.Command("bash", filepath.Join(root, "scripts", "sign-local.sh"), "--all")
	cmd.Dir = root
	cmd.Env = env
	out, err = cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("make all path must warn and stay unsigned rather than guess: %v\n%s", err, out)
	}
	if !strings.Contains(strings.ToLower(string(out)), "more than one") && !strings.Contains(string(out), "multiple") {
		t.Fatalf("expected a clear multiple-identity warning:\n%s", out)
	}
}

func TestMakefileLocalSignAndReleasePath(t *testing.T) {
	root := repoRoot(t)
	src, err := os.ReadFile(filepath.Join(root, "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	for _, want := range []string{
		"scripts/sign-local.sh",
		"zone.dort.protonmcp.cli",
		"zone.dort.protonmcp.daemon",
		"zone.dort.protonmcp.shim",
		"zone.dort.protonmcp.touchid",
		"zone.dort.protonmcp.lockwatch",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("Makefile missing %q", want)
		}
	}
	for _, want := range []string{
		"DEVELOPER_ID",
		"--options=runtime",
		"--timestamp",
		"scripts/protonmcp.entitlements",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("release sign path lost %q", want)
		}
	}
}

func TestMakeMissingIdentityWarning(t *testing.T) {
	root := repoRoot(t)
	fakeBin := t.TempDir()
	installFakes(t, fakeBin, filepath.Join(t.TempDir(), "security.log"), t.TempDir(), t.TempDir())
	cmd := exec.Command("make", "local-sign-status")
	cmd.Dir = root
	cmd.Env = append(fakePathEnv(t, fakeBin),
		"FAKE_SECURITY_LOG="+filepath.Join(t.TempDir(), "security.log"),
		"FAKE_SECURITY_CAPTURE="+t.TempDir(),
		"FAKE_CERT_FIXTURES="+t.TempDir(),
		"FAKE_STATE_FILE="+filepath.Join(t.TempDir(), "state"),
		"FAKE_KC_STATE=empty",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("make local-sign-status failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "scripts/make-local-signing-cert.sh") {
		t.Fatalf("make missing-identity path must warn, got:\n%s", out)
	}
}

func TestIntegrityCheckUnchanged(t *testing.T) {
	root := repoRoot(t)
	src, err := os.ReadFile(filepath.Join(root, "cmd", "protonmcpd", "integrity.go"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	if !strings.Contains(s, `expectedTeamID = "346JJCHZP7"`) {
		t.Fatal("daemon team ID / integrity check must stay unchanged")
	}
}

func TestDocsCoverLocalSigning(t *testing.T) {
	root := repoRoot(t)
	cfg, err := os.ReadFile(filepath.Join(root, "docs", "configuration.md"))
	if err != nil {
		t.Fatal(err)
	}
	sec, err := os.ReadFile(filepath.Join(root, "docs", "security.md"))
	if err != nil {
		t.Fatal(err)
	}
	setup, err := os.ReadFile(filepath.Join(root, "scripts", "signing-setup.md"))
	if err != nil {
		t.Fatal(err)
	}
	c := string(cfg)
	for _, want := range []string{
		"proto-mcp local signing",
		"scripts/make-local-signing-cert.sh",
		"Always Allow",
		"protonmcp daemon install",
		"Touch ID",
		"SHA-1",
	} {
		if !strings.Contains(c, want) {
			t.Errorf("configuration docs missing %q", want)
		}
	}
	if strings.Contains(c, `delete-identity -c "proto-mcp local signing"`) {
		t.Error("removal docs must delete by SHA-1, not by name")
	}
	s := string(sec)
	if !strings.Contains(s, "proto-mcp local signing") {
		t.Error("security.md must name the local signing identity")
	}
	if !strings.Contains(strings.ToLower(s), "impersonat") {
		t.Error("security.md must note impersonation risk")
	}
	if strings.Contains(strings.ToLower(s), "partition list") || strings.Contains(s, "apple:") {
		t.Error("security.md must not describe a signing-key partition list")
	}
	if !strings.Contains(s, "Always Allow") {
		t.Error("security.md must describe the one-time codesign Always Allow")
	}
	if strings.Contains(s, "without a prompt") {
		t.Error("security.md must not claim codesign can use the key without a prompt")
	}
	if !strings.Contains(string(setup), "Always Allow") {
		t.Error("signing-setup.md must describe the one-time codesign Always Allow")
	}
	if !strings.Contains(strings.ToLower(s), "throwaway") && !strings.Contains(s, "PKCS#12") && !strings.Contains(s, "p12") {
		t.Error("security.md must document the ephemeral p12 passphrase visibility")
	}
	if !strings.Contains(s, "mode-600") && !strings.Contains(s, "0600") && !strings.Contains(s, "mode 600") {
		t.Error("security.md must note the mode-600 passphrase file is readable by same-user processes until exit")
	}
	if !strings.Contains(strings.ToLower(s), "best-effort") || !strings.Contains(s, "APFS") {
		t.Error("security.md must note that overwriting key material is best-effort on APFS/SSD copy-on-write")
	}
	if strings.Contains(string(setup), "build all 4 binaries unsigned") {
		t.Error("signing-setup.md still says make all builds unsigned")
	}
}

func certEnv(t *testing.T, state string) ([]string, string) {
	t.Helper()
	fakeBin := t.TempDir()
	logFile := filepath.Join(t.TempDir(), "security.log")
	capture := t.TempDir()
	fixtures := t.TempDir()
	installFakes(t, fakeBin, logFile, capture, fixtures)
	env := append(fakePathEnv(t, fakeBin),
		"FAKE_SECURITY_LOG="+logFile,
		"FAKE_SECURITY_CAPTURE="+capture,
		"FAKE_CERT_FIXTURES="+fixtures,
		"FAKE_STATE_FILE="+filepath.Join(t.TempDir(), "state"),
		"FAKE_KC_STATE="+state,
		"TMPDIR="+t.TempDir(),
	)
	return env, logFile
}

func readLog(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func containsFlag(log, flag string) bool {
	for _, line := range strings.Split(log, "\n") {
		for _, f := range strings.Fields(line) {
			if f == flag {
				return true
			}
		}
	}
	return false
}

func loginPasswordFlag(log string) bool {
	for _, line := range strings.Split(log, "\n") {
		fields := strings.Fields(line)
		for i, f := range fields {
			if f == "-k" && i+1 < len(fields) && fields[i+1] != "" && !strings.HasPrefix(fields[i+1], "-") {
				// -k is also used by some security commands for keychain path.
				// A login-password flag is -k followed by something that is not a keychain path.
				if !strings.Contains(fields[i+1], "keychain") {
					return true
				}
			}
			if f == "unlock-keychain" {
				return true
			}
		}
	}
	return false
}

func assertRecoveryOrder(t *testing.T, out string) {
	t.Helper()
	reason := strings.Index(strings.ToLower(out), "did not")
	if reason < 0 {
		reason = strings.Index(strings.ToLower(out), "verif")
	}
	del := strings.Index(out, "delete-identity -Z ")
	rerun := strings.LastIndex(out, "make-local-signing-cert.sh")
	if reason < 0 || del < 0 || rerun < 0 {
		t.Fatalf("recovery must explain the failure, print delete-by-SHA-1, then say to re-run:\n%s", out)
	}
	if !(reason < del && del < rerun) {
		t.Fatalf("recovery text order must be failure, delete-by-SHA-1, then re-run:\n%s", out)
	}
}

func assertLocalCert(t *testing.T, certPath string) {
	t.Helper()
	out, err := exec.Command("openssl", "x509", "-in", certPath, "-noout", "-subject", "-dates", "-text").CombinedOutput()
	if err != nil {
		t.Fatalf("openssl x509: %v\n%s", err, out)
	}
	text := string(out)
	if !strings.Contains(text, localIdentity) {
		t.Fatalf("certificate CN must be exactly %q\n%s", localIdentity, text)
	}
	if !strings.Contains(text, "Code Signing") && !strings.Contains(strings.ToLower(text), "code signing") {
		t.Fatalf("certificate missing code-signing EKU\n%s", text)
	}

	endOut, err := exec.Command("openssl", "x509", "-in", certPath, "-noout", "-enddate").CombinedOutput()
	if err != nil {
		t.Fatalf("enddate: %v\n%s", err, endOut)
	}
	line := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(string(endOut)), "notAfter="))
	end, err := time.Parse("Jan 2 15:04:05 2006 MST", line)
	if err != nil {
		end, err = time.Parse("Jan  2 15:04:05 2006 MST", line)
		if err != nil {
			t.Fatalf("parse notAfter %q: %v", line, err)
		}
	}
	want := time.Now().AddDate(10, 0, 0)
	delta := end.Sub(want)
	if delta < -36*time.Hour || delta > 36*time.Hour {
		t.Fatalf("certificate expires %s, want about %s (10 calendar years)", end, want)
	}
}
