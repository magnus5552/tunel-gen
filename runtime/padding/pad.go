// Package padding implements packet-length obfuscation for tunnel-gen.
// Padding is applied to plaintext frames *before* AEAD encryption, so
// observers see only the padded (encrypted) lengths.
package padding

import (
	"crypto/rand"
	"fmt"
	"math/big"

	"tunnel-gen/dsl"
)

// Engine pads outbound plaintext and strips padding from inbound plaintext.
type Engine interface {
	// Pad adds padding to plaintext. Returns the padded bytes.
	Pad(plaintext []byte) ([]byte, error)
	// Unpad removes padding previously added by Pad.
	Unpad(padded []byte) ([]byte, error)
}

// ── Frame format for padded messages ─────────────────────────────────────────
//
//   [2 bytes: original length (big-endian)] [original bytes] [padding bytes]
//
// The receiver reads the first 2 bytes to find the original length, then
// slices out the payload and discards the rest.

// Pad prepends a 2-byte length header and appends padding bytes.
func padFrame(plaintext []byte, padTo int) ([]byte, error) {
	orig := len(plaintext)
	total := 2 + padTo // 2-byte header + body
	if orig+2 > total {
		total = orig + 2 // can't pad down; just add header
	}
	out := make([]byte, total)
	out[0] = byte(orig >> 8)
	out[1] = byte(orig)
	copy(out[2:], plaintext)
	// Fill padding with random bytes
	if _, err := rand.Read(out[2+orig:]); err != nil {
		return nil, err
	}
	return out, nil
}

// Unpad extracts the original payload from a padded frame.
func unpadFrame(padded []byte) ([]byte, error) {
	if len(padded) < 2 {
		return nil, fmt.Errorf("padding: frame too short (%d bytes)", len(padded))
	}
	orig := int(padded[0])<<8 | int(padded[1])
	if orig+2 > len(padded) {
		return nil, fmt.Errorf("padding: length field %d exceeds frame size %d", orig, len(padded)-2)
	}
	return padded[2 : 2+orig], nil
}

// ── None ─────────────────────────────────────────────────────────────────────

type noneEngine struct{}

func (e *noneEngine) Pad(p []byte) ([]byte, error)   { return p, nil }
func (e *noneEngine) Unpad(p []byte) ([]byte, error) { return p, nil }

// ── Fixed ─────────────────────────────────────────────────────────────────────

type fixedEngine struct{ size int }

func (e *fixedEngine) Pad(p []byte) ([]byte, error) {
	return padFrame(p, e.size)
}
func (e *fixedEngine) Unpad(p []byte) ([]byte, error) {
	return unpadFrame(p)
}

// ── Random ────────────────────────────────────────────────────────────────────

type randomEngine struct{ min, max int }

func (e *randomEngine) Pad(p []byte) ([]byte, error) {
	r, err := randInt(e.min, e.max)
	if err != nil {
		return nil, err
	}
	return padFrame(p, r)
}
func (e *randomEngine) Unpad(p []byte) ([]byte, error) {
	return unpadFrame(p)
}

// ── Mimicry ───────────────────────────────────────────────────────────────────
// Mimicry samples frame sizes from a built-in empirical histogram.
// Histograms represent the *encrypted* packet length distributions of
// popular traffic classes measured on ISCXVPN2016.

type mimicryEngine struct {
	buckets []int // cumulative weight array
	sizes   []int // corresponding target frame sizes
}

func (e *mimicryEngine) Pad(p []byte) ([]byte, error) {
	size := e.sampleSize()
	return padFrame(p, size)
}
func (e *mimicryEngine) Unpad(p []byte) ([]byte, error) {
	return unpadFrame(p)
}

func (e *mimicryEngine) sampleSize() int {
	total := e.buckets[len(e.buckets)-1]
	r, err := randInt(0, total-1)
	if err != nil || total == 0 {
		return 1400 // fallback
	}
	for i, b := range e.buckets {
		if r < b {
			return e.sizes[i]
		}
	}
	return e.sizes[len(e.sizes)-1]
}

// Built-in mimicry profiles (coarse empirical histograms).
// Each entry: (cumulativeWeight, targetPaddedSize).
var profiles = map[string]struct{ buckets, sizes []int }{
	"chrome-browsing": {
		// Bimodal: many small ACK-like frames and large data frames.
		buckets: []int{40, 65, 78, 88, 95, 100},
		sizes:   []int{60, 200, 500, 900, 1300, 1460},
	},
	"video-streaming": {
		// Mostly large frames, few small.
		buckets: []int{5, 10, 20, 60, 100},
		sizes:   []int{100, 300, 700, 1300, 1460},
	},
	"ssh-interactive": {
		// Mostly small frames (keystrokes + responses).
		buckets: []int{60, 80, 92, 98, 100},
		sizes:   []int{40, 80, 160, 512, 1024},
	},
}

// ── Factory ───────────────────────────────────────────────────────────────────

// New creates a padding Engine from the DSL config.
func New(cfg *dsl.PaddingConf) (Engine, error) {
	switch cfg.Mode {
	case "", "none":
		return &noneEngine{}, nil

	case "fixed":
		if cfg.FixedSize <= 0 {
			return nil, fmt.Errorf("padding: fixed_size must be > 0")
		}
		return &fixedEngine{size: cfg.FixedSize}, nil

	case "random":
		if cfg.RandomMin <= 0 || cfg.RandomMax <= 0 || cfg.RandomMin > cfg.RandomMax {
			return nil, fmt.Errorf("padding: random_min (%d) and random_max (%d) are invalid",
				cfg.RandomMin, cfg.RandomMax)
		}
		return &randomEngine{min: cfg.RandomMin, max: cfg.RandomMax}, nil

	case "mimicry":
		prof, ok := profiles[cfg.Profile]
		if !ok {
			return nil, fmt.Errorf("padding: unknown mimicry profile %q (available: chrome-browsing, video-streaming, ssh-interactive)",
				cfg.Profile)
		}
		return &mimicryEngine{buckets: prof.buckets, sizes: prof.sizes}, nil

	default:
		return nil, fmt.Errorf("padding: unknown mode %q", cfg.Mode)
	}
}

// randInt returns a cryptographically random integer in [min, max] inclusive.
func randInt(min, max int) (int, error) {
	if min >= max {
		return min, nil
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(max-min+1)))
	if err != nil {
		return 0, err
	}
	return min + int(n.Int64()), nil
}
