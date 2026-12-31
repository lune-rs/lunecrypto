// Task `legacy-hmac-sha1`: the HMAC-SHA-1 of a one-time code, RFC 4226 (Go).
//
// Only for one-time codes (RFC 4226, RFC 6238) and protocols that require it; never new designs.
//
// The same scenario as examples/legacy-hmac-sha1/rust/main.rs. lunecrypto computes the HMAC only:
// the application truncates the tag to a code, compares codes in constant time, limits the
// attempts and refuses a used code.
//
// Secrets: the key is wiped before the program ends and nothing secret is printed.
package main

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"

	lunecrypto "lunecrypto/go"
	"lunecrypto/go/mac/legacyhmacsha1"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "legacy-hmac-sha1:", err)
		os.Exit(1)
	}
}

func run() error {
	// The secret of RFC 4226 appendix D, so that the result can be checked. A real secret comes
	// from legacyhmacsha1.GenerateKey or from the enrolment data.
	key, err := legacyhmacsha1.KeyFromBytes([]byte("12345678901234567890"))
	if err != nil {
		return fmt.Errorf("KeyFromBytes: %w", err)
	}
	defer key.Wipe()

	// The message is the counter, 8 bytes, big-endian (for TOTP: the time step).
	counter := binary.BigEndian.AppendUint64(nil, 0)
	tag, err := legacyhmacsha1.Compute(key, counter)
	if err != nil {
		return fmt.Errorf("Compute: %w", err)
	}

	// The appendix's HMAC-SHA-1 value for counter 0, checked in constant time.
	expected, err := hex.DecodeString("cc93cf18508d94934c64b65d8ba7667fb7cde4b0")
	if err != nil {
		return fmt.Errorf("DecodeString: %w", err)
	}
	if err := legacyhmacsha1.Verify(key, counter, expected); err != nil {
		return fmt.Errorf("Verify: %w", err)
	}
	if err := legacyhmacsha1.Verify(key, counter, tag.Bytes()); err != nil {
		return fmt.Errorf("Verify the computed tag: %w", err)
	}

	// A truncated tag is refused: Verify never checks a code.
	if err := legacyhmacsha1.Verify(key, counter, expected[:16]); !errors.Is(err, lunecrypto.ErrRejected) {
		return fmt.Errorf("a truncated tag gave %v, expected ErrRejected", err)
	}
	fmt.Println("legacy-hmac-sha1: ok")
	return nil
}
