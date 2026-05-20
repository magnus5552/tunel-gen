package handshake

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/hkdf"
	"tunnel-gen/dsl"
)

// CustomHandshaker executes an explicit byte-level handshake sequence
// defined in the DSL.  This is the most flexible option: each step can
// send/receive raw bytes, enforce validation predicates, or derive keys.
//
// After all steps complete, a session key is derived from the accumulated
// transcript hash (SHA-256) mixed with the PSK.
//
// Example DSL:
//
//	steps:
//	  - type: send
//	    payload: "deadbeef{{rand:4}}"
//	  - type: recv
//	    length: 8
//	    validate: "cafe"
//	  - type: derive
//	    derive_as: session_key
type CustomHandshaker struct {
	steps []dsl.CustomStep
	psk   []byte // optional PSK for key derivation
}

// NewCustom creates a CustomHandshaker from the DSL step list.
// pskHex may be empty; if provided it must be 32 bytes hex.
func NewCustom(steps []dsl.CustomStep, pskHex string) (*CustomHandshaker, error) {
	var psk []byte
	if pskHex != "" {
		var err error
		psk, err = hex.DecodeString(pskHex)
		if err != nil {
			return nil, fmt.Errorf("custom: psk: %w", err)
		}
	}
	return &CustomHandshaker{steps: steps, psk: psk}, nil
}

func (h *CustomHandshaker) Initiate(conn net.Conn) (*Result, error) {
	return h.run(conn, true)
}

func (h *CustomHandshaker) Respond(conn net.Conn) (*Result, error) {
	res, err := h.run(conn, false)
	if err != nil {
		return nil, ErrFallback
	}
	return res, nil
}

// run executes all steps in order, building a transcript hash.
func (h *CustomHandshaker) run(conn net.Conn, initiator bool) (*Result, error) {
	transcript := sha256.New()
	keys := map[string][]byte{} // named keys from "derive" steps

	for i, step := range h.steps {
		switch step.Type {
		case "send":
			payload, err := expandPayload(step.Payload, keys)
			if err != nil {
				return nil, fmt.Errorf("custom step %d (send): %w", i, err)
			}
			transcript.Write(payload)
			if _, err := conn.Write(payload); err != nil {
				return nil, fmt.Errorf("custom step %d (send): write: %w", i, err)
			}

		case "recv":
			n := step.Length
			if n <= 0 {
				return nil, fmt.Errorf("custom step %d (recv): length must be > 0", i)
			}
			buf := make([]byte, n)
			if _, err := io.ReadFull(conn, buf); err != nil {
				return nil, fmt.Errorf("custom step %d (recv): read: %w", i, err)
			}
			transcript.Write(buf)
			if step.Validate != "" {
				if err := validateBytes(buf, step.Validate); err != nil {
					return nil, fmt.Errorf("custom step %d (recv): validate: %w", i, err)
				}
			}
			keys["last_recv"] = buf

		case "derive":
			name := step.DeriveAs
			if name == "" {
				return nil, fmt.Errorf("custom step %d (derive): derive_as is required", i)
			}
			ikm := transcript.Sum(nil)
			if len(h.psk) > 0 {
				mac := hmac.New(sha256.New, h.psk)
				mac.Write(ikm)
				ikm = mac.Sum(nil)
			}
			dk := make([]byte, 32)
			r := hkdf.New(sha256.New, ikm, nil, []byte(name))
			if _, err := io.ReadFull(r, dk); err != nil {
				return nil, fmt.Errorf("custom step %d (derive): %w", i, err)
			}
			keys[name] = dk

		case "sleep":
			d := time.Duration(step.DelayMs) * time.Millisecond
			time.Sleep(d)

		default:
			return nil, fmt.Errorf("custom step %d: unknown type %q", i, step.Type)
		}
	}

	// Derive final session keys from transcript + PSK
	ikm := transcript.Sum(nil)
	var send, recv [32]byte

	infoSend := "tunnel-custom-send-v1"
	infoRecv := "tunnel-custom-recv-v1"
	if !initiator {
		infoSend, infoRecv = infoRecv, infoSend
	}

	salt := h.psk // may be nil
	rSend := hkdf.New(sha256.New, ikm, salt, []byte(infoSend))
	rRecv := hkdf.New(sha256.New, ikm, salt, []byte(infoRecv))
	if _, err := io.ReadFull(rSend, send[:]); err != nil {
		return nil, fmt.Errorf("custom: derive send key: %w", err)
	}
	if _, err := io.ReadFull(rRecv, recv[:]); err != nil {
		return nil, fmt.Errorf("custom: derive recv key: %w", err)
	}

	return &Result{SendKey: send, RecvKey: recv, IsNoise: false}, nil
}

// expandPayload replaces template tokens in the payload string.
//
// Supported tokens:
//   {{rand:N}}   – N cryptographically random bytes
//   {{time:8}}   – current Unix timestamp as 8-byte little-endian
//   {{key:name}} – named key from a prior "derive" step
//
// The remainder of the string is interpreted as hex.
func expandPayload(template string, keys map[string][]byte) ([]byte, error) {
	re := regexp.MustCompile(`\{\{(\w+)(?::([^}]*))?\}\}`)

	var parts [][]byte
	last := 0
	for _, match := range re.FindAllStringSubmatchIndex(template, -1) {
		// Hex part before this token
		hexPart := template[last:match[0]]
		if hexPart != "" {
			b, err := hex.DecodeString(strings.ReplaceAll(hexPart, " ", ""))
			if err != nil {
				return nil, fmt.Errorf("invalid hex %q: %w", hexPart, err)
			}
			parts = append(parts, b)
		}
		// Token
		verb := template[match[2]:match[3]]
		var arg string
		if match[4] >= 0 {
			arg = template[match[4]:match[5]]
		}
		expanded, err := evalToken(verb, arg, keys)
		if err != nil {
			return nil, err
		}
		parts = append(parts, expanded)
		last = match[1]
	}
	// Trailing hex
	if last < len(template) {
		b, err := hex.DecodeString(strings.ReplaceAll(template[last:], " ", ""))
		if err != nil {
			return nil, fmt.Errorf("invalid trailing hex %q: %w", template[last:], err)
		}
		parts = append(parts, b)
	}
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out, nil
}

func evalToken(verb, arg string, keys map[string][]byte) ([]byte, error) {
	switch verb {
	case "rand":
		n := 0
		fmt.Sscanf(arg, "%d", &n)
		if n <= 0 {
			return nil, fmt.Errorf("{{rand:N}}: N must be > 0")
		}
		b := make([]byte, n)
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		return b, nil

	case "time":
		n := 8
		fmt.Sscanf(arg, "%d", &n)
		var buf [8]byte
		binary.LittleEndian.PutUint64(buf[:], uint64(time.Now().Unix()))
		return buf[:n], nil

	case "key":
		if v, ok := keys[arg]; ok {
			return v, nil
		}
		return nil, fmt.Errorf("{{key:%s}}: key not found (was it derived in an earlier step?)", arg)

	default:
		return nil, fmt.Errorf("unknown template verb %q", verb)
	}
}

// validateBytes checks that received matches the expected predicate.
// Predicate formats:
//   "deadbeef"       – received must begin with these hex bytes
//   "regex:<pattern>" – received interpreted as UTF-8 must match the regex
func validateBytes(received []byte, predicate string) error {
	if strings.HasPrefix(predicate, "regex:") {
		pattern := predicate[6:]
		re, err := regexp.Compile(pattern)
		if err != nil {
			return fmt.Errorf("regex compile: %w", err)
		}
		if !re.Match(received) {
			return fmt.Errorf("response %q does not match regex %q", hex.EncodeToString(received), pattern)
		}
		return nil
	}
	// Default: hex prefix match
	want, err := hex.DecodeString(predicate)
	if err != nil {
		return fmt.Errorf("validate hex: %w", err)
	}
	if len(received) < len(want) {
		return fmt.Errorf("response too short: want prefix %q (%d bytes), got %d bytes",
			predicate, len(want), len(received))
	}
	if !hmac.Equal(received[:len(want)], want) {
		return fmt.Errorf("response prefix mismatch: want %q, got %q",
			predicate, hex.EncodeToString(received[:len(want)]))
	}
	return nil
}

// NewHandshaker is a factory that creates the right Handshaker from the DSL config.
func NewHandshaker(cfg *dsl.HandshakeConf) (Handshaker, error) {
	switch cfg.Type {
	case "noise":
		return NewNoise(&cfg.Noise)
	case "tls-token":
		return NewTLSToken(&cfg.TLSToken)
	case "custom":
		return NewCustom(cfg.Steps, "")
	case "none":
		return &noopHandshaker{}, nil
	default:
		return nil, fmt.Errorf("handshake: unknown type %q", cfg.Type)
	}
}

// noopHandshaker performs no handshake and derives keys from zeros.
// This is useful only for testing; do not use in production.
type noopHandshaker struct{}

func (n *noopHandshaker) Initiate(_ net.Conn) (*Result, error) {
	return &Result{IsNoise: false}, nil
}
func (n *noopHandshaker) Respond(_ net.Conn) (*Result, error) {
	return &Result{IsNoise: false}, nil
}
