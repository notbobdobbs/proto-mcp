//go:build darwin

package store

import (
	"testing"

	"github.com/just-an-oldsalt/proto-mcp/internal/keystore"
	"github.com/just-an-oldsalt/proto-mcp/internal/secret"
)

// loadStoreKey returns the mirror key from the macOS Keychain, creating
// it on first use. The directory is unused: the key is not stored next
// to the database.
//
// PROTONMCP_STORE_KEY (64 hex chars) is honored only by a binary built
// with go test. GitHub's macOS runner blocks in SecItemAdd waiting for
// a keychain dialog; the race job sets this so store tests do not touch
// that keychain. testing.Testing is the gate: a production binary whose
// argv[0] merely ends in ".test" still refuses the variable.
func loadStoreKey(dir string) (secret.Secret, error) {
	_ = dir
	if s, ok, err := testStoreKey(); ok || err != nil {
		return s, err
	}
	return keystore.LoadOrCreateStoreKey()
}

func testStoreKey() (secret.Secret, bool, error) {
	return storeKeyFromEnv(testing.Testing())
}
