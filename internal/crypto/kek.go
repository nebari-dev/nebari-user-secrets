// Package crypto implements envelope encryption for owner records: a random
// data key per user seals that user's values, and a master key (the KEK) wraps
// the data key.
package crypto

import (
	"context"
	"errors"

	"github.com/nebari-dev/nebari-user-secrets/internal/model"
)

// ErrDecrypt is returned for every failure to unwrap or open ciphertext: wrong
// key, wrong associated data, tampering or short input. It carries no detail.
var ErrDecrypt = errors.New("decrypt_failed")

// ErrKEKUnavailable is returned when the master key cannot be loaded or a
// required key id is not held. It is distinct from ErrDecrypt so callers can
// tell "key gone" from "data bad". The service fails closed on it (503
// kek_unavailable); it never generates a replacement key.
var ErrKEKUnavailable = errors.New("kek_unavailable")

// KeyEncryptionKey wraps and unwraps data keys under a master key. Every
// method returns ErrKEKUnavailable when the key it needs is not held or cannot
// be read; Unwrap returns ErrDecrypt when the key is held but does not open w.
type KeyEncryptionKey interface {
	PrimaryID(ctx context.Context) (string, error)
	// Wrap wraps dek under the primary master key.
	Wrap(ctx context.Context, dek []byte, ownerSub string) (model.WrappedKey, error)
	// Unwrap unwraps w under the master key named by w.KEKID.
	Unwrap(ctx context.Context, w model.WrappedKey, ownerSub string) ([]byte, error)
}
