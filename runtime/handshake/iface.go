// Package handshake implements key-exchange and authentication layers
// for tunnel-gen protocols.
package handshake

import (
	"net"

	"github.com/flynn/noise"
)

// Result holds the output of a completed handshake.
// Either the NoiseCiphers pair (for Noise-based handshakes) or raw key
// material (for other handshake types) will be populated.
type Result struct {
	// NoiseSend and NoiseRecv are the Noise CipherState objects for the
	// two traffic directions. Valid only after a Noise handshake.
	NoiseSend *noise.CipherState
	NoiseRecv *noise.CipherState

	// SendKey / RecvKey hold raw 32-byte session keys for non-Noise handshakes.
	SendKey [32]byte
	RecvKey [32]byte

	// IsNoise indicates whether to use the Noise cipher states for framing.
	IsNoise bool
}

// Handshaker performs an authenticated key exchange over an open connection.
type Handshaker interface {
	// Initiate runs the initiator (client) side of the handshake.
	Initiate(conn net.Conn) (*Result, error)

	// Respond runs the responder (server) side of the handshake.
	// It returns (nil, ErrFallback) if the connection should be forwarded
	// to the fallback target instead of being handled as a tunnel.
	Respond(conn net.Conn) (*Result, error)
}

// ErrFallback is returned by Respond when the incoming connection does not
// carry a valid handshake and should be redirected to the fallback target.
var ErrFallback = &fallbackError{}

type fallbackError struct{}

func (e *fallbackError) Error() string { return "handshake: not a tunnel client – use fallback" }

// IsFallback reports whether err is ErrFallback.
func IsFallback(err error) bool { _, ok := err.(*fallbackError); return ok }
