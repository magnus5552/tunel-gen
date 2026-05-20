package handshake

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"time"

	"golang.org/x/crypto/hkdf"
	"tunnel-gen/dsl"
)

// TLSTokenHandshaker implements the session-ticket auth-token mechanism.
//
// Design (similar to Cloak / Reality approach):
//   Client side:
//     1. The TLS handshake is already complete (transport layer).
//     2. After TLS, the client sends a 48-byte auth token over the
//        established TLS connection.  The token = HKDF(PSK, timestamp_8B,
//        "tunnel-token-v1").
//
//   Server side:
//     1. Server reads 48 bytes.
//     2. Validates the HMAC over a ±30-second window.
//     3. On success: sends a 1-byte ACK (0x01) and continues.
//     4. On failure: returns ErrFallback; the caller proxies to the fallback.
//
// Note: This handshake runs *after* the TLS handshake, which means the token
// is encrypted by TLS in transit.  This is intentional: even if the token
// format were known, an observer sees only TLS application data.
type TLSTokenHandshaker struct {
	cfg *dsl.TLSTokenConf
	psk []byte
}

// NewTLSToken creates a TLSTokenHandshaker from the DSL config.
func NewTLSToken(cfg *dsl.TLSTokenConf) (*TLSTokenHandshaker, error) {
	psk, err := hex.DecodeString(cfg.PSK)
	if err != nil {
		return nil, fmt.Errorf("tls-token: psk: %w", err)
	}
	return &TLSTokenHandshaker{cfg: cfg, psk: psk}, nil
}

const (
	tokenInfoStr = "tunnel-token-v1"
	ackByte      = byte(0x01)
	nackByte     = byte(0x00)
	windowSecs   = 30 // ±30 s clock tolerance
)

// Initiate sends the auth token and waits for the server ACK.
// After this call the conn is ready for data-phase framing.
func (h *TLSTokenHandshaker) Initiate(conn net.Conn) (*Result, error) {
	token, err := h.makeToken(time.Now().Unix())
	if err != nil {
		return nil, err
	}
	if _, err := conn.Write(token); err != nil {
		return nil, fmt.Errorf("tls-token: send token: %w", err)
	}

	// Wait for server ACK
	var ack [1]byte
	if _, err := io.ReadFull(conn, ack[:]); err != nil {
		return nil, fmt.Errorf("tls-token: read ack: %w", err)
	}
	if ack[0] != ackByte {
		return nil, fmt.Errorf("tls-token: server rejected token (not a tunnel server?)")
	}

	// Derive data-phase session keys from PSK
	send, recv, err := h.deriveSessionKeys()
	if err != nil {
		return nil, err
	}
	return &Result{SendKey: send, RecvKey: recv, IsNoise: false}, nil
}

// Respond reads the client token and validates it.
func (h *TLSTokenHandshaker) Respond(conn net.Conn) (*Result, error) {
	// We need the TLS conn to peek at the underlying handshake state,
	// but at this layer we already have a net.Conn post-TLS handshake.
	// So we just read the 48-byte token directly.
	tokenLen := h.cfg.Length
	if tokenLen <= 0 {
		tokenLen = 48
	}
	buf := make([]byte, tokenLen)
	if _, err := io.ReadFull(conn, buf); err != nil {
		// Can't read token – treat as non-tunnel client
		return nil, ErrFallback
	}

	if !h.validateToken(buf) {
		// Invalid token → send NACK + signal fallback
		conn.Write([]byte{nackByte}) //nolint:errcheck
		return nil, ErrFallback
	}

	// Send ACK
	if _, err := conn.Write([]byte{ackByte}); err != nil {
		return nil, fmt.Errorf("tls-token: send ack: %w", err)
	}

	send, recv, err := h.deriveSessionKeys()
	if err != nil {
		return nil, err
	}
	// Server's send ↔ client's recv and vice-versa
	return &Result{SendKey: recv, RecvKey: send, IsNoise: false}, nil
}

// makeToken derives a time-bound token:
//   token = HKDF-SHA256(PSK, timestamp_8LE, "tunnel-token-v1")[:tokenLen]
func (h *TLSTokenHandshaker) makeToken(ts int64) ([]byte, error) {
	var salt [8]byte
	binary.LittleEndian.PutUint64(salt[:], uint64(ts))

	tokenLen := h.cfg.Length
	if tokenLen <= 0 {
		tokenLen = 48
	}
	r := hkdf.New(sha256.New, h.psk, salt[:], []byte(tokenInfoStr))
	tok := make([]byte, tokenLen)
	if _, err := io.ReadFull(r, tok); err != nil {
		return nil, fmt.Errorf("tls-token: derive token: %w", err)
	}
	return tok, nil
}

// validateToken checks the received token against the ±windowSecs clock window.
func (h *TLSTokenHandshaker) validateToken(received []byte) bool {
	now := time.Now().Unix()
	for delta := int64(-windowSecs); delta <= windowSecs; delta++ {
		expected, err := h.makeToken(now + delta)
		if err != nil {
			continue
		}
		if hmac.Equal(received, expected) {
			return true
		}
	}
	return false
}

// deriveSessionKeys derives symmetric send and recv keys from the PSK.
func (h *TLSTokenHandshaker) deriveSessionKeys() ([32]byte, [32]byte, error) {
	var send, recv [32]byte
	rSend := hkdf.New(sha256.New, h.psk, nil, []byte("tunnel-send-v1"))
	rRecv := hkdf.New(sha256.New, h.psk, nil, []byte("tunnel-recv-v1"))
	if _, err := io.ReadFull(rSend, send[:]); err != nil {
		return send, recv, fmt.Errorf("tls-token: derive send key: %w", err)
	}
	if _, err := io.ReadFull(rRecv, recv[:]); err != nil {
		return send, recv, fmt.Errorf("tls-token: derive recv key: %w", err)
	}
	return send, recv, nil
}

// PeekTLSConn attempts to cast conn to a *tls.Conn for SNI access.
// Returns nil if conn is not a TLS connection.
func PeekTLSConn(conn net.Conn) *tls.Conn {
	tc, _ := conn.(*tls.Conn)
	return tc
}

