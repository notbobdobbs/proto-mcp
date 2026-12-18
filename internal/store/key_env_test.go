package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStoreKeyRejectsEnvOutsideTestEvenIfArgv0LooksLikeATest(t *testing.T) {
	t.Setenv("PROTONMCP_STORE_KEY", strings.Repeat("ab", 32))
	old := os.Args[0]
	os.Args[0] = filepath.Join(t.TempDir(), "not-a-test.test")
	t.Cleanup(func() { os.Args[0] = old })

	s, ok, err := storeKeyFromEnv(false)
	s.Zero()
	if ok || err == nil {
		t.Fatalf("production honored PROTONMCP_STORE_KEY (ok=%v err=%v)", ok, err)
	}
	if !strings.Contains(err.Error(), "test binaries") {
		t.Fatal(err)
	}
}

func TestStoreKeyHonorsEnvInTestEvenIfArgv0IsNotATestBinary(t *testing.T) {
	t.Setenv("PROTONMCP_STORE_KEY", strings.Repeat("cd", 32))
	old := os.Args[0]
	os.Args[0] = filepath.Join(t.TempDir(), "protonmcp")
	t.Cleanup(func() { os.Args[0] = old })

	s, ok, err := storeKeyFromEnv(true)
	if err != nil || !ok {
		t.Fatalf("test key refused: ok=%v err=%v", ok, err)
	}
	defer s.Zero()
	if len(s.Bytes()) != 32 {
		t.Fatalf("len %d, want 32", len(s.Bytes()))
	}
}

func TestStoreKeyIgnoresEmptyEnv(t *testing.T) {
	t.Setenv("PROTONMCP_STORE_KEY", "")
	s, ok, err := storeKeyFromEnv(false)
	s.Zero()
	if err != nil || ok {
		t.Fatalf("empty env: ok=%v err=%v", ok, err)
	}
}
