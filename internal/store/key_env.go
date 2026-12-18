package store

import (
	"encoding/hex"
	"errors"
	"os"

	"github.com/just-an-oldsalt/proto-mcp/internal/secret"
)

// storeKeyFromEnv reads PROTONMCP_STORE_KEY. allowTestKey is
// testing.Testing() at the production call site, so a renamed or
// spoofed argv[0] cannot skip the macOS keychain. An empty variable
// is ignored. A set variable on a production binary is an error:
// the process must not open the mirror with a caller-supplied key.
func storeKeyFromEnv(allowTestKey bool) (secret.Secret, bool, error) {
	raw := os.Getenv("PROTONMCP_STORE_KEY")
	if raw == "" {
		return secret.Secret{}, false, nil
	}
	if !allowTestKey {
		return secret.Secret{}, false, errors.New("store: PROTONMCP_STORE_KEY is only honored by test binaries")
	}
	b, err := hex.DecodeString(raw)
	if err != nil || len(b) != 32 {
		return secret.Secret{}, true, errors.New("store: PROTONMCP_STORE_KEY must be 64 hex characters")
	}
	return secret.New(b), true, nil
}
