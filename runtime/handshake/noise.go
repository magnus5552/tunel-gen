package handshake

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strings"

	"tunnel-gen/dsl"

	"github.com/flynn/noise"
)

// NoiseHandshaker implements the Noise Protocol Framework key exchange.
// It supports all standard Noise patterns and their psk variants, with
// configurable cipher suite and optional prologue.
//
// After a successful handshake the Result contains two independent
// noise.CipherState objects (NoiseSend / NoiseRecv) that the frame layer
// uses directly for AEAD encryption with automatic nonce management.
type NoiseHandshaker struct {
	cfg       *dsl.NoiseConf
	localKP   noise.DHKey
	remoteKey []byte // 32-byte remote static public key (may be nil)
	psk       []byte // 32-byte PSK (may be nil)
	prologue  []byte
	cs        noise.CipherSuite
	pattern   noise.HandshakePattern
}

// NewNoise constructs a NoiseHandshaker from the DSL config.
func NewNoise(cfg *dsl.NoiseConf) (*NoiseHandshaker, error) {
	cs, err := parseCipherSuite(cfg.CipherSuite)
	if err != nil {
		return nil, err
	}

	pattern, err := parsePattern(cfg.Pattern)
	if err != nil {
		return nil, err
	}

	h := &NoiseHandshaker{cfg: cfg, cs: cs, pattern: pattern}

	// Local keypair
	if cfg.LocalKey == "" || cfg.LocalKey == "generate" {
		kp, err := cs.GenerateKeypair(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("noise: generate keypair: %w", err)
		}
		h.localKP = kp
	} else {
		priv, err := hex.DecodeString(cfg.LocalKey)
		if err != nil {
			return nil, fmt.Errorf("noise: local_key: %w", err)
		}
		// justReader has a pointer receiver, so pass &jr to satisfy io.Reader.
		jr := justReader(priv)
		kp, err := cs.GenerateKeypair(&jr)
		if err != nil {
			return nil, fmt.Errorf("noise: generate keypair from local_key: %w", err)
		}
		h.localKP = kp
	}

	// Remote static public key
	if cfg.RemoteKey != "" {
		rk, err := hex.DecodeString(cfg.RemoteKey)
		if err != nil {
			return nil, fmt.Errorf("noise: remote_key: %w", err)
		}
		h.remoteKey = rk
	}

	// PSK
	if cfg.PSK != "" {
		psk, err := hex.DecodeString(cfg.PSK)
		if err != nil {
			return nil, fmt.Errorf("noise: psk: %w", err)
		}
		h.psk = psk
	}

	// Prologue
	if cfg.Prologue != "" {
		p, err := hex.DecodeString(cfg.Prologue)
		if err != nil {
			return nil, fmt.Errorf("noise: prologue: %w", err)
		}
		h.prologue = p
	}

	return h, nil
}

// LocalPublicKey returns the local static public key bytes (hex-encoded).
// Useful for key distribution: print this on first run and share with peers.
func (h *NoiseHandshaker) LocalPublicKey() string {
	return hex.EncodeToString(h.localKP.Public)
}

// Initiate performs the handshake as the initiator (client side).
func (h *NoiseHandshaker) Initiate(conn net.Conn) (*Result, error) {
	hs, err := h.newState(true)
	if err != nil {
		return nil, err
	}
	return runHandshake(conn, hs, true)
}

// Respond performs the handshake as the responder (server side).
func (h *NoiseHandshaker) Respond(conn net.Conn) (*Result, error) {
	hs, err := h.newState(false)
	if err != nil {
		return nil, err
	}
	res, err := runHandshake(conn, hs, false)
	if err != nil {
		// Any error during the Noise handshake is treated as an unknown client
		// so the caller can redirect to fallback.
		return nil, ErrFallback
	}
	return res, nil
}

func (h *NoiseHandshaker) newState(initiator bool) (*noise.HandshakeState, error) {
	cfg := noise.Config{
		CipherSuite:   h.cs,
		Pattern:       h.pattern,
		Initiator:     initiator,
		StaticKeypair: h.localKP,
		Prologue:      h.prologue,
	}
	if len(h.remoteKey) > 0 {
		cfg.PeerStatic = h.remoteKey
	}
	if len(h.psk) > 0 {
		cfg.PresharedKey = h.psk
		cfg.PresharedKeyPlacement = pskPlacement(h.cfg.Pattern)
	}
	return noise.NewHandshakeState(cfg)
}

// runHandshake drives the Noise message exchange over conn.
//
// In all standard Noise patterns the message direction alternates starting
// with the initiator: message index 0 is sent by the initiator, index 1 by
// the responder, index 2 by the initiator, and so on.
// The noise library returns non-nil CipherState values only after the last
// message, which is how we detect completion.
//
// Wire framing: [2 bytes big-endian length][N bytes message]
func runHandshake(conn net.Conn, hs *noise.HandshakeState, initiator bool) (*Result, error) {
	for msgIdx := 0; msgIdx < 10; msgIdx++ {
		// Even-indexed messages are sent by the initiator; odd by the responder.
		isSend := (msgIdx%2 == 0) == initiator

		var cs0, cs1 *noise.CipherState

		if isSend {
			out, c0, c1, err := hs.WriteMessage(nil, nil)
			if err != nil {
				return nil, fmt.Errorf("noise: write message %d: %w", msgIdx, err)
			}
			if err := writeFrame(conn, out); err != nil {
				return nil, fmt.Errorf("noise: send message %d: %w", msgIdx, err)
			}
			cs0, cs1 = c0, c1
		} else {
			frame, err := readFrame(conn)
			if err != nil {
				return nil, fmt.Errorf("noise: recv message %d: %w", msgIdx, err)
			}
			_, c0, c1, err := hs.ReadMessage(nil, frame)
			if err != nil {
				return nil, fmt.Errorf("noise: process message %d: %w", msgIdx, err)
			}
			cs0, cs1 = c0, c1
		}

		// cs0 = initiator->responder, cs1 = responder->initiator.
		// The library returns non-nil states only after the last message.
		if cs0 != nil && cs1 != nil {
			if initiator {
				return &Result{NoiseSend: cs0, NoiseRecv: cs1, IsNoise: true}, nil
			}
			return &Result{NoiseSend: cs1, NoiseRecv: cs0, IsNoise: true}, nil
		}
	}
	return nil, fmt.Errorf("noise: handshake did not complete after 10 messages")
}

// writeFrame sends a length-prefixed frame over the wire.
func writeFrame(conn net.Conn, data []byte) error {
	hdr := [2]byte{byte(len(data) >> 8), byte(len(data))}
	if _, err := conn.Write(hdr[:]); err != nil {
		return err
	}
	_, err := conn.Write(data)
	return err
}

// readFrame reads a length-prefixed frame from the wire.
func readFrame(conn net.Conn) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, err
	}
	n := int(hdr[0])<<8 | int(hdr[1])
	if n > 65535 {
		return nil, fmt.Errorf("frame too large: %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// parseCipherSuite maps the DSL cipher_suite string to a noise.CipherSuite.
func parseCipherSuite(s string) (noise.CipherSuite, error) {
	switch s {
	case "25519:ChaChaPoly:BLAKE2s":
		return noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashBLAKE2s), nil
	case "25519:ChaChaPoly:SHA256":
		return noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashSHA256), nil
	case "25519:AESGCM:SHA256":
		return noise.NewCipherSuite(noise.DH25519, noise.CipherAESGCM, noise.HashSHA256), nil
	case "25519:AESGCM:SHA512":
		return noise.NewCipherSuite(noise.DH25519, noise.CipherAESGCM, noise.HashSHA512), nil
	default:
		return nil, fmt.Errorf("noise: unknown cipher_suite %q", s)
	}
}

// basePatternMap maps base Noise pattern names to their HandshakePattern values.
var basePatternMap = map[string]noise.HandshakePattern{
	"N":  noise.HandshakeN,
	"K":  noise.HandshakeK,
	"X":  noise.HandshakeX,
	"NN": noise.HandshakeNN,
	"KN": noise.HandshakeKN,
	"NK": noise.HandshakeNK,
	"KK": noise.HandshakeKK,
	"XN": noise.HandshakeXN,
	"NX": noise.HandshakeNX,
	"IN": noise.HandshakeIN,
	"XK": noise.HandshakeXK,
	"IK": noise.HandshakeIK,
	"XX": noise.HandshakeXX,
	"IX": noise.HandshakeIX,
	"KX": noise.HandshakeKX,
}

// parsePattern maps a DSL pattern name (e.g. "IKpsk2", "XX", "NNpsk0") to a
// noise.HandshakePattern. PSK variants strip the "psk<N>" suffix to find the
// base pattern; the PSK placement index is handled separately via pskPlacement.
func parsePattern(name string) (noise.HandshakePattern, error) {
	base := name
	if idx := strings.Index(name, "psk"); idx >= 0 {
		base = name[:idx]
	}
	if p, ok := basePatternMap[base]; ok {
		return p, nil
	}
	return noise.HandshakePattern{}, fmt.Errorf("noise: unknown pattern %q", name)
}

// pskPlacement returns the message index (1-based) at which the PSK is injected,
// derived from the pattern name suffix (e.g. "IKpsk2" -> 2).
func pskPlacement(pattern string) int {
	idx := strings.Index(pattern, "psk")
	if idx < 0 {
		return 0
	}
	if idx+3 >= len(pattern) {
		return 0
	}
	return int(pattern[idx+3] - '0')
}

// justReader wraps a fixed byte slice as an io.Reader (for deterministic key
// generation from a known private key seed).
type justReader []byte

func (j *justReader) Read(p []byte) (int, error) {
	n := copy(p, *j)
	*j = (*j)[n:]
	if n == 0 {
		return 0, io.EOF
	}
	return n, nil
}
