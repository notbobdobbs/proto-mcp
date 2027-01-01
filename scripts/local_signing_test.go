package scripts_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const localIdentity = "proto-mcp local signing"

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
	return append(os.Environ(),
		"PATH="+fakeBin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"HOME="+t.TempDir(),
	)
}

// TestCertScriptCreatesIdentityOnce covers the one-time local signing
// certificate: exact name, 10-year lifetime, code-signing EKU, login
// Keychain import with a non-exportable codesign-only key, no secrets
// on argv or in output, and a no-op when the identity already exists.
func TestCertScriptCreatesIdentityOnce(t *testing.T) {
	root := repoRoot(t)
	script := filepath.Join(root, "scripts", "make-local-signing-cert.sh")
	if _, err := os.Stat(script); err != nil {
		t.Fatalf("missing cert script: %v", err)
	}

	fakeBin := t.TempDir()
	logFile := filepath.Join(t.TempDir(), "security.log")
	capture := t.TempDir()
	writeFake(t, fakeBin, "security", `#!/bin/sh
log="${FAKE_SECURITY_LOG:?}"
capture="${FAKE_SECURITY_CAPTURE:?}"
printf '%s\n' "$*" >> "$log"
cmd="$1"
shift
case "$cmd" in
  find-identity|find-certificate)
    if [ "${FAKE_IDENTITY_PRESENT:-}" = "1" ]; then
      echo '  1) ABCDEF "proto-mcp local signing"'
      echo '     1 identities found'
      exit 0
    fi
    echo '     0 identities found'
    exit 1
    ;;
  import)
    src="$1"
    base=$(basename "$src")
    cp "$src" "$capture/$base"
    exit 0
    ;;
  set-key-partition-list|add-trusted-cert)
    exit 0
    ;;
  *)
    echo "unexpected security command: $cmd $*" >&2
    exit 1
    ;;
esac
`)

	tmpRoot := t.TempDir()
	env := append(fakePathEnv(t, fakeBin),
		"FAKE_SECURITY_LOG="+logFile,
		"FAKE_SECURITY_CAPTURE="+capture,
		"TMPDIR="+tmpRoot,
	)

	cmd := exec.Command("bash", script)
	cmd.Dir = root
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("cert script failed: %v\n%s", err, out)
	}
	text := string(out)
	if strings.Contains(text, "BEGIN ") && (strings.Contains(text, "PRIVATE KEY") || strings.Contains(text, "RSA PRIVATE KEY")) {
		t.Fatalf("script printed private key material:\n%s", text)
	}
	if strings.Contains(strings.ToLower(text), "password") && strings.Contains(text, "-P") {
		t.Fatalf("script output looks like it leaked a password flag:\n%s", text)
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
	if !strings.Contains(log, " -x") && !strings.Contains(log, "\t-x") && !containsFlag(log, "-x") {
		t.Fatalf("import missing -x (non-exportable), log:\n%s", log)
	}
	if !strings.Contains(log, "-T /usr/bin/codesign") {
		t.Fatalf("import missing -T /usr/bin/codesign, log:\n%s", log)
	}
	if containsFlag(log, "-A") {
		t.Fatalf("import used -A (any application), log:\n%s", log)
	}
	if containsFlag(log, "-P") {
		t.Fatalf("password appeared on a security command line, log:\n%s", log)
	}
	if !strings.Contains(log, "set-key-partition-list") {
		t.Fatalf("expected set-key-partition-list for codesign, log:\n%s", log)
	}
	if !strings.Contains(log, "codesign") {
		t.Fatalf("partition list should mention codesign, log:\n%s", log)
	}
	if strings.Contains(log, "set-key-partition-list") && containsFlag(partitionLines(log), "-k") {
		t.Fatalf("login password must not be passed with -k, log:\n%s", log)
	}

	entries, err := os.ReadDir(capture)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) == 0 {
		t.Fatal("security import captured no files")
	}

	certPath := findCapturedCert(t, capture)
	assertLocalCert(t, certPath)

	leftovers, err := os.ReadDir(tmpRoot)
	if err != nil {
		t.Fatal(err)
	}
	if len(leftovers) != 0 {
		t.Fatalf("temp dir not cleaned: %v", leftovers)
	}

	// Second run must be a no-op and must not import again.
	if err := os.WriteFile(logFile, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	cmd = exec.Command("bash", script)
	cmd.Dir = root
	cmd.Env = append(env, "FAKE_IDENTITY_PRESENT=1")
	out, err = cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("idempotent re-run failed: %v\n%s", err, out)
	}
	logBytes, err = os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	log = string(logBytes)
	if strings.Contains(log, "import ") {
		t.Fatalf("re-run imported again; must never overwrite:\n%s", log)
	}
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
		"3650",
		"login.keychain",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("cert script missing %q", want)
		}
	}
	if strings.Contains(s, "set-generic-password-partition-list") {
		t.Error("cert script must not use set-generic-password-partition-list")
	}
	if strings.Contains(s, " -P ") || strings.Contains(s, "pass:") {
		t.Error("cert script must not put a password on the command line")
	}
}

func TestSignLocalMissingIdentityWarnsAndSucceeds(t *testing.T) {
	root := repoRoot(t)
	script := filepath.Join(root, "scripts", "sign-local.sh")
	if _, err := os.Stat(script); err != nil {
		t.Fatalf("missing sign-local script: %v", err)
	}

	fakeBin := t.TempDir()
	writeFake(t, fakeBin, "security", `#!/bin/sh
echo '     0 identities found'
exit 0
`)
	writeFake(t, fakeBin, "codesign", `#!/bin/sh
echo "codesign should not run when identity is missing: $*" >&2
exit 1
`)

	bin := filepath.Join(t.TempDir(), "protonmcp")
	if err := os.WriteFile(bin, []byte("fake"), 0o755); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command("bash", script, bin, "zone.dort.protonmcp.cli")
	cmd.Dir = root
	cmd.Env = fakePathEnv(t, fakeBin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("missing identity must not fail the build: %v\n%s", err, out)
	}
	text := string(out)
	if !strings.Contains(text, "scripts/make-local-signing-cert.sh") {
		t.Fatalf("warning must point at the cert script, got:\n%s", text)
	}
	if !strings.Contains(strings.ToLower(text), "warning") {
		t.Fatalf("expected a clear warning, got:\n%s", text)
	}
}

func TestSignLocalUsesStableIdentityAndIdentifier(t *testing.T) {
	root := repoRoot(t)
	script := filepath.Join(root, "scripts", "sign-local.sh")
	fakeBin := t.TempDir()
	logFile := filepath.Join(t.TempDir(), "codesign.log")
	writeFake(t, fakeBin, "security", `#!/bin/sh
echo '  1) ABCDEF "proto-mcp local signing"'
echo '     1 identities found'
exit 0
`)
	writeFake(t, fakeBin, "codesign", `#!/bin/sh
printf '%s\n' "$*" >> "${FAKE_CODESIGN_LOG:?}"
exit 0
`)

	bin := filepath.Join(t.TempDir(), "protonmcpd")
	if err := os.WriteFile(bin, []byte("fake"), 0o755); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command("bash", script, bin, "zone.dort.protonmcp.daemon")
	cmd.Dir = root
	cmd.Env = append(fakePathEnv(t, fakeBin), "FAKE_CODESIGN_LOG="+logFile)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("sign-local failed: %v\n%s", err, out)
	}
	logBytes, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	log := string(logBytes)
	for _, want := range []string{
		"--force",
		`--sign proto-mcp local signing`,
		"--identifier zone.dort.protonmcp.daemon",
		bin,
	} {
		if !strings.Contains(log, want) {
			t.Errorf("codesign invocation missing %q\nlog: %s", want, log)
		}
	}
	if strings.Contains(log, "--options=runtime") || strings.Contains(log, "--options runtime") {
		t.Errorf("local signing must not require hardened runtime: %s", log)
	}
	if !strings.Contains(log, "scripts/protonmcp.entitlements") && !strings.Contains(log, "protonmcp.entitlements") {
		t.Errorf("local signing should keep the release entitlements where they apply: %s", log)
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
	// Release signing stays on the Developer ID path.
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

func TestMakeDryRunMissingIdentityWarning(t *testing.T) {
	root := repoRoot(t)
	fakeBin := t.TempDir()
	writeFake(t, fakeBin, "security", `#!/bin/sh
echo '     0 identities found'
exit 0
`)
	writeFake(t, fakeBin, "codesign", `#!/bin/sh
echo "codesign should not run: $*" >&2
exit 1
`)

	cmd := exec.Command("make", "local-sign-status")
	cmd.Dir = root
	cmd.Env = fakePathEnv(t, fakeBin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("make local-sign-status failed: %v\n%s", err, out)
	}
	text := string(out)
	if !strings.Contains(text, "scripts/make-local-signing-cert.sh") {
		t.Fatalf("make missing-identity path must warn and point at the script, got:\n%s", text)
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
	if !strings.Contains(s, "protonmcp daemon install") {
		t.Fatal("integrity check should still tell operators to re-run daemon install")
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
	c := string(cfg)
	for _, want := range []string{
		"proto-mcp local signing",
		"scripts/make-local-signing-cert.sh",
		"Always Allow",
		"protonmcp daemon install",
		"Touch ID",
	} {
		if !strings.Contains(c, want) {
			t.Errorf("configuration docs missing %q", want)
		}
	}
	s := string(sec)
	if !strings.Contains(s, "proto-mcp local signing") {
		t.Error("security.md must name the local signing identity")
	}
	if !strings.Contains(strings.ToLower(s), "impersonat") {
		t.Error("security.md must note that use of the signing key could impersonate proto-mcp to the Keychain")
	}
}

func containsFlag(log, flag string) bool {
	for _, line := range strings.Split(log, "\n") {
		fields := strings.Fields(line)
		for _, f := range fields {
			if f == flag {
				return true
			}
		}
	}
	return false
}

func partitionLines(log string) string {
	var b strings.Builder
	for _, line := range strings.Split(log, "\n") {
		if strings.Contains(line, "set-key-partition-list") {
			b.WriteString(line)
			b.WriteByte('\n')
		}
	}
	return b.String()
}

func findCapturedCert(t *testing.T, capture string) string {
	t.Helper()
	var pems []string
	err := filepath.Walk(capture, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.Contains(string(b), "BEGIN CERTIFICATE") {
			pems = append(pems, path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(pems) == 0 {
		t.Fatal("no captured certificate PEM")
	}
	return pems[0]
}

func assertLocalCert(t *testing.T, certPath string) {
	t.Helper()
	out, err := exec.Command("openssl", "x509", "-in", certPath, "-noout", "-subject", "-dates", "-ext", "extendedKeyUsage,keyUsage").CombinedOutput()
	if err != nil {
		// LibreSSL / older openssl may not support -ext; fall back.
		out, err = exec.Command("openssl", "x509", "-in", certPath, "-noout", "-text").CombinedOutput()
		if err != nil {
			t.Fatalf("openssl x509: %v\n%s", err, out)
		}
	}
	text := string(out)
	if !strings.Contains(text, "CN") || !strings.Contains(text, localIdentity) {
		t.Fatalf("certificate CN must be exactly %q\n%s", localIdentity, text)
	}
	if !strings.Contains(text, "Code Signing") && !strings.Contains(text, "codeSigning") && !strings.Contains(strings.ToLower(text), "code signing") {
		t.Fatalf("certificate missing code-signing EKU\n%s", text)
	}

	endOut, err := exec.Command("openssl", "x509", "-in", certPath, "-noout", "-enddate").CombinedOutput()
	if err != nil {
		t.Fatalf("enddate: %v\n%s", err, endOut)
	}
	line := strings.TrimSpace(string(endOut))
	line = strings.TrimPrefix(line, "notAfter=")
	end, err := time.Parse("Jan 2 15:04:05 2006 MST", line)
	if err != nil {
		// openssl sometimes pads the day with an extra space
		end, err = time.Parse("Jan  2 15:04:05 2006 MST", line)
		if err != nil {
			t.Fatalf("parse notAfter %q: %v", line, err)
		}
	}
	years := end.Sub(time.Now()).Hours() / 24 / 365
	if years < 9.5 || years > 10.6 {
		t.Fatalf("certificate validity is %.2f years, want about 10", years)
	}
}
