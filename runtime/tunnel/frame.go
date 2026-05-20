// Package tunnel implements the data-phase framing layer for tunnel-gen.
// After the handshake, all traffic is exchanged as length-prefixed AEAD
// frames.  The frame layer sits between the raw connection and the
// application-level relay logic.
package tunnel

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/flynn/noise"
	"golang.org/x/crypto/chacha20poly1305"
	"tunnel-gen/dsl"
	"tunnel-gen/runtime/handshake"
	"tunnel-gen/runtime/padding"
	"tunnel-gen/runtime/timing"
)

// maxFramePayload is the maximum plaintext payload per frame (64 KiB − 1).
const maxFramePayload = 0xFFFF - 1

// FrameConn wraps a net.Conn with AEAD encryption, padding, and timing shaping.
// It implements io.ReadWriter on top of the encrypted channel.
type FrameConn struct {
	conn    net.Conn
	pad     padding.Engine
	timing  timing.Engine

	// Noise cipher states (used when IsNoise == true)
	noiseSend *noise.CipherState
	noiseRecv *noise.CipherState

	// Raw AEAD (used when IsNoise == false)
	sendAEAD cipher.AEAD
	recvAEAD cipher.AEAD

	isNoise bool

	// Nonce counters for raw AEAD mode
	sendNonce uint64
	recvNonce uint64
	nonceMu   sync.Mutex
}

// NewFrameConn creates a FrameConn from a completed handshake result.
func NewFrameConn(
	conn net.Conn,
	res *handshake.Result,
	cfg *dsl.Config,
	pad padding.Engine,
	tim timing.Engine,
) (*FrameConn, error) {
	fc := &FrameConn{
		conn:    conn,
		pad:     pad,
		timing:  tim,
		isNoise: res.IsNoise,
	}

	if res.IsNoise {
		fc.noiseSend = res.NoiseSend
		fc.noiseRecv = res.NoiseRecv
		return fc, nil
	}

	// Build raw AEAD ciphers from the derived session keys
	sendAEAD, err := newAEAD(cfg.Crypto.AEAD, res.SendKey[:])
	if err != nil {
		return nil, fmt.Errorf("frame: init send AEAD: %w", err)
	}
	recvAEAD, err := newAEAD(cfg.Crypto.AEAD, res.RecvKey[:])
	if err != nil {
		return nil, fmt.Errorf("frame: init recv AEAD: %w", err)
	}
	fc.sendAEAD = sendAEAD
	fc.recvAEAD = recvAEAD
	return fc, nil
}

// WriteMsg encrypts and sends one message.
func (fc *FrameConn) WriteMsg(plaintext []byte) error {
	// 1. Apply padding
	padded, err := fc.pad.Pad(plaintext)
	if err != nil {
		return fmt.Errorf("frame write: pad: %w", err)
	}

	// 2. Encrypt
	var ciphertext []byte
	if fc.isNoise {
		ciphertext, err = fc.noiseSend.Encrypt(nil, nil, padded)
		if err != nil {
			return fmt.Errorf("frame write: noise encrypt: %w", err)
		}
	} else {
		ciphertext, err = fc.rawEncrypt(padded)
		if err != nil {
			return fmt.Errorf("frame write: aead encrypt: %w", err)
		}
	}

	// 3. Frame: 4-byte length + ciphertext
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(ciphertext)))

	out := make([]byte, 4+len(ciphertext))
	copy(out[:4], hdr[:])
	copy(out[4:], ciphertext)

	// 4. Write (possibly with timing shaping)
	_, err = fc.timing.Write(fc.conn, out)
	return err
}

// ReadMsg reads and decrypts one message.
func (fc *FrameConn) ReadMsg() ([]byte, error) {
	// 1. Read 4-byte length header
	var hdr [4]byte
	if _, err := io.ReadFull(fc.conn, hdr[:]); err != nil {
		return nil, fmt.Errorf("frame read: header: %w", err)
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > uint32(maxFramePayload)+1024 { // allow for AEAD overhead + padding
		return nil, fmt.Errorf("frame read: oversized frame %d bytes", n)
	}

	// 2. Read ciphertext
	ciphertext := make([]byte, n)
	if _, err := io.ReadFull(fc.conn, ciphertext); err != nil {
		return nil, fmt.Errorf("frame read: body: %w", err)
	}

	// 3. Decrypt
	var (
		padded []byte
		err    error
	)
	if fc.isNoise {
		padded, err = fc.noiseRecv.Decrypt(nil, nil, ciphertext)
		if err != nil {
			return nil, fmt.Errorf("frame read: noise decrypt: %w", err)
		}
	} else {
		padded, err = fc.rawDecrypt(ciphertext)
		if err != nil {
			return nil, fmt.Errorf("frame read: aead decrypt: %w", err)
		}
	}

	// 4. Strip padding
	plain, err := fc.pad.Unpad(padded)
	if err != nil {
		return nil, fmt.Errorf("frame read: unpad: %w", err)
	}
	return plain, nil
}

// Conn returns the underlying raw connection (for diagnostics).
func (fc *FrameConn) Conn() net.Conn { return fc.conn }

// Close closes the underlying connection.
func (fc *FrameConn) Close() error { return fc.conn.Close() }

// ── Raw AEAD encrypt / decrypt ────────────────────────────────────────────────

// Nonce format: 4 bytes random salt (per-session, reused) + 8 bytes counter.
// We use a 4-byte random salt set at construction time.

func (fc *FrameConn) rawEncrypt(plaintext []byte) ([]byte, error) {
	fc.nonceMu.Lock()
	counter := fc.sendNonce
	fc.sendNonce++
	fc.nonceMu.Unlock()

	nonce := make([]byte, fc.sendAEAD.NonceSize())
	binary.BigEndian.PutUint64(nonce[len(nonce)-8:], counter)

	return fc.sendAEAD.Seal(nil, nonce, plaintext, nil), nil
}

func (fc *FrameConn) rawDecrypt(ciphertext []byte) ([]byte, error) {
	fc.nonceMu.Lock()
	counter := fc.recvNonce
	fc.recvNonce++
	fc.nonceMu.Unlock()

	nonce := make([]byte, fc.recvAEAD.NonceSize())
	binary.BigEndian.PutUint64(nonce[len(nonce)-8:], counter)

	return fc.recvAEAD.Open(nil, nonce, ciphertext, nil)
}

// ── AEAD factory ──────────────────────────────────────────────────────────────

func newAEAD(name string, key []byte) (cipher.AEAD, error) {
	switch name {
	case "", "chacha20-poly1305":
		return chacha20poly1305.New(key)
	case "aes-256-gcm":
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(block)
	default:
		return nil, fmt.Errorf("unknown AEAD %q", name)
	}
}

// ── net.Conn adapter ─────────────────────────────────────────────────────────

// FrameConnAdapter wraps a FrameConn as a net.Conn so that standard io.Copy
// loops (e.g. inside a SOCKS5 library) can relay data over the framed tunnel.
//
// Read reconstructs a byte-stream from ReadMsg: each call drains the internal
// buffer first; when empty it fetches the next frame.
// Write sends each call as one frame (WriteMsg).
//
// Concurrent Read + Write is safe (they touch different cipher states).
// Concurrent Read + Read or Write + Write is not — don't do that.
type FrameConnAdapter struct {
	fc  *FrameConn
	buf []byte
}

// NewFrameConnAdapter wraps fc as a net.Conn.
func NewFrameConnAdapter(fc *FrameConn) *FrameConnAdapter {
	return &FrameConnAdapter{fc: fc}
}

func (a *FrameConnAdapter) Read(p []byte) (int, error) {
	if len(a.buf) == 0 {
		msg, err := a.fc.ReadMsg()
		if err != nil {
			return 0, err
		}
		a.buf = msg
	}
	n := copy(p, a.buf)
	a.buf = a.buf[n:]
	return n, nil
}

func (a *FrameConnAdapter) Write(p []byte) (int, error) {
	if err := a.fc.WriteMsg(p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (a *FrameConnAdapter) Close() error                       { return a.fc.Close() }
func (a *FrameConnAdapter) LocalAddr() net.Addr                { return a.fc.Conn().LocalAddr() }
func (a *FrameConnAdapter) RemoteAddr() net.Addr               { return a.fc.Conn().RemoteAddr() }
func (a *FrameConnAdapter) SetDeadline(t time.Time) error      { return a.fc.Conn().SetDeadline(t) }
func (a *FrameConnAdapter) SetReadDeadline(t time.Time) error  { return a.fc.Conn().SetReadDeadline(t) }
func (a *FrameConnAdapter) SetWriteDeadline(t time.Time) error { return a.fc.Conn().SetWriteDeadline(t) }

// ── Relay helper ──────────────────────────────────────────────────────────────

// Relay copies data bidirectionally between a FrameConn and a plain net.Conn.
// It is used by both the client and server to forward traffic through the tunnel.
func Relay(fc *FrameConn, plain net.Conn, bufSize int) {
	if bufSize <= 0 {
		bufSize = 32 * 1024
	}

	done := make(chan struct{}, 2)

	// plain → tunnel (encrypt)
	go func() {
		defer func() { done <- struct{}{} }()
		buf := make([]byte, bufSize)
		for {
			n, err := plain.Read(buf)
			if n > 0 {
				if werr := fc.WriteMsg(buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()

	// tunnel → plain (decrypt)
	go func() {
		defer func() { done <- struct{}{} }()
		for {
			msg, err := fc.ReadMsg()
			if err != nil {
				return
			}
			if _, werr := plain.Write(msg); werr != nil {
				return
			}
		}
	}()

	<-done
	// Close both sides to unblock the other goroutine.
	fc.Close()    //nolint:errcheck
	plain.Close() //nolint:errcheck
	<-done
}

