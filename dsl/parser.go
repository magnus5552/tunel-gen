package dsl

import (
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// LoadConfig reads and validates a YAML DSL file.
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("dsl: read %q: %w", path, err)
	}
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("dsl: parse %q: %w", path, err)
	}
	if err := applyDefaults(&cfg); err != nil {
		return nil, err
	}
	if err := validate(&cfg); err != nil {
		return nil, fmt.Errorf("dsl: validate %q: %w", path, err)
	}
	return &cfg, nil
}

// applyDefaults fills in zero-value fields with sensible defaults.
func applyDefaults(c *Config) error {
	if c.Version == 0 {
		c.Version = 1
	}
	if c.Transport.Type == "" {
		c.Transport.Type = "tls"
	}
	if c.Transport.TLS.Version == "" {
		c.Transport.TLS.Version = "1.3"
	}
	if c.Transport.TLS.Fingerprint == "" {
		c.Transport.TLS.Fingerprint = "go"
	}
	if c.Handshake.Type == "" {
		c.Handshake.Type = "noise"
	}
	if c.Handshake.Noise.Pattern == "" {
		c.Handshake.Noise.Pattern = "IKpsk2"
	}
	if c.Handshake.Noise.CipherSuite == "" {
		c.Handshake.Noise.CipherSuite = "25519:ChaChaPoly:BLAKE2s"
	}
	if c.Handshake.TLSToken.Field == "" {
		c.Handshake.TLSToken.Field = "session_ticket"
	}
	if c.Handshake.TLSToken.KDF == "" {
		c.Handshake.TLSToken.KDF = "hkdf-sha256"
	}
	if c.Handshake.TLSToken.Length == 0 {
		c.Handshake.TLSToken.Length = 48
	}
	if c.Crypto.AEAD == "" {
		c.Crypto.AEAD = "chacha20-poly1305"
	}
	if c.Crypto.KDF == "" {
		c.Crypto.KDF = "hkdf-sha256"
	}
	if c.Padding.Mode == "" {
		c.Padding.Mode = "none"
	}
	if c.Timing.Mode == "" {
		c.Timing.Mode = "none"
	}
	if c.Fallback.Mode == "" && c.Fallback.Enabled {
		c.Fallback.Mode = "reverse-proxy"
	}
	return nil
}

// validate checks field values for correctness.
func validate(c *Config) error {
	if c.Protocol == "" {
		return fmt.Errorf("protocol name is required")
	}

	// Transport
	switch c.Transport.Type {
	case "tls", "raw-tcp", "raw-udp":
	default:
		return fmt.Errorf("transport.type: unknown %q (want tls|raw-tcp|raw-udp)", c.Transport.Type)
	}
	if c.Transport.Port <= 0 || c.Transport.Port > 65535 {
		return fmt.Errorf("transport.port must be 1–65535, got %d", c.Transport.Port)
	}

	// TLS fingerprint
	if c.Transport.Type == "tls" {
		switch c.Transport.TLS.Fingerprint {
		case "chrome-120", "firefox-120", "safari-17", "go", "random":
		default:
			return fmt.Errorf("transport.tls.fingerprint: unknown %q", c.Transport.TLS.Fingerprint)
		}
	}

	// Handshake
	switch c.Handshake.Type {
	case "noise", "tls-token", "custom", "none":
	default:
		return fmt.Errorf("handshake.type: unknown %q (want noise|tls-token|custom|none)", c.Handshake.Type)
	}

	if c.Handshake.Type == "noise" {
		if err := validateNoiseConf(&c.Handshake.Noise); err != nil {
			return fmt.Errorf("handshake.noise: %w", err)
		}
	}

	if c.Handshake.Type == "tls-token" {
		if c.Handshake.TLSToken.PSK == "" {
			return fmt.Errorf("handshake.tls_token.psk is required")
		}
		if err := requireHex("handshake.tls_token.psk", c.Handshake.TLSToken.PSK, 32); err != nil {
			return err
		}
		if c.Transport.Type != "tls" {
			return fmt.Errorf("handshake.type=tls-token requires transport.type=tls")
		}
	}

	if c.Handshake.Type == "custom" {
		if len(c.Handshake.Steps) == 0 {
			return fmt.Errorf("handshake.type=custom requires at least one step in handshake.steps")
		}
		for i, s := range c.Handshake.Steps {
			if err := validateCustomStep(i, s); err != nil {
				return err
			}
		}
	}

	// Crypto
	switch c.Crypto.AEAD {
	case "chacha20-poly1305", "aes-256-gcm":
	default:
		return fmt.Errorf("crypto.aead: unknown %q", c.Crypto.AEAD)
	}

	// Padding
	switch c.Padding.Mode {
	case "none", "fixed", "random", "mimicry":
	default:
		return fmt.Errorf("padding.mode: unknown %q", c.Padding.Mode)
	}
	if c.Padding.Mode == "fixed" && c.Padding.FixedSize <= 0 {
		return fmt.Errorf("padding.fixed_size must be > 0 when mode=fixed")
	}
	if c.Padding.Mode == "random" {
		if c.Padding.RandomMin <= 0 || c.Padding.RandomMax <= 0 {
			return fmt.Errorf("padding.random_min and random_max must be > 0 when mode=random")
		}
		if c.Padding.RandomMin > c.Padding.RandomMax {
			return fmt.Errorf("padding.random_min must be ≤ random_max")
		}
	}

	// Timing
	switch c.Timing.Mode {
	case "none", "batch", "delay":
	default:
		return fmt.Errorf("timing.mode: unknown %q", c.Timing.Mode)
	}

	// Fallback
	if c.Fallback.Enabled {
		if c.Fallback.Target == "" {
			return fmt.Errorf("fallback.target is required when fallback.enabled=true")
		}
		switch c.Fallback.Mode {
		case "reverse-proxy", "static":
		default:
			return fmt.Errorf("fallback.mode: unknown %q", c.Fallback.Mode)
		}
	}

	return nil
}

func validateNoiseConf(n *NoiseConf) error {
	validPatterns := map[string]bool{
		"N": true, "K": true, "X": true,
		"NN": true, "KN": true, "NK": true, "KK": true,
		"XN": true, "IN": true, "XK": true, "IK": true,
		"XX": true, "IX": true,
		"Npsk0": true, "Kpsk0": true, "Xpsk1": true,
		"NNpsk0": true, "NNpsk2": true,
		"NKpsk0": true, "NKpsk2": true,
		"NXpsk2": true, "XNpsk3": true, "XKpsk3": true,
		"XXpsk3": true, "KNpsk0": true, "KNpsk2": true,
		"KKpsk0": true, "KKpsk2": true, "KXpsk2": true,
		"INpsk1": true, "INpsk2": true, "IKpsk2": true,
		"IXpsk2": true,
	}
	if !validPatterns[n.Pattern] {
		return fmt.Errorf("unknown pattern %q; see https://noiseprotocol.org/noise.html for valid patterns", n.Pattern)
	}

	validCS := map[string]bool{
		"25519:ChaChaPoly:BLAKE2s": true,
		"25519:ChaChaPoly:SHA256":  true,
		"25519:AESGCM:SHA256":      true,
		"25519:AESGCM:SHA512":      true,
	}
	if !validCS[n.CipherSuite] {
		return fmt.Errorf("unknown cipher_suite %q", n.CipherSuite)
	}

	isPSKPattern := strings.Contains(n.Pattern, "psk")
	if isPSKPattern && n.PSK == "" {
		return fmt.Errorf("psk is required for pattern %q", n.Pattern)
	}
	if n.PSK != "" {
		if err := requireHex("psk", n.PSK, 32); err != nil {
			return err
		}
	}
	if n.LocalKey != "" && n.LocalKey != "generate" {
		if err := requireHex("local_key", n.LocalKey, 32); err != nil {
			return err
		}
	}
	if n.RemoteKey != "" {
		if err := requireHex("remote_key", n.RemoteKey, 32); err != nil {
			return err
		}
	}
	if n.Prologue != "" {
		if _, err := hex.DecodeString(n.Prologue); err != nil {
			return fmt.Errorf("prologue is not valid hex: %w", err)
		}
	}
	return nil
}

func validateCustomStep(i int, s CustomStep) error {
	switch s.Type {
	case "send", "recv", "derive", "sleep":
	default:
		return fmt.Errorf("handshake.steps[%d].type: unknown %q (want send|recv|derive|sleep)", i, s.Type)
	}
	if s.Type == "send" && s.Payload == "" {
		return fmt.Errorf("handshake.steps[%d]: send step requires a payload", i)
	}
	if s.Type == "recv" && s.Length <= 0 {
		return fmt.Errorf("handshake.steps[%d]: recv step requires length > 0", i)
	}
	if s.Type == "derive" && s.DeriveAs == "" {
		return fmt.Errorf("handshake.steps[%d]: derive step requires derive_as", i)
	}
	return nil
}

// requireHex validates that a field is valid hex of exactly wantBytes bytes.
func requireHex(field, s string, wantBytes int) error {
	b, err := hex.DecodeString(s)
	if err != nil {
		return fmt.Errorf("%s is not valid hex: %w", field, err)
	}
	if len(b) != wantBytes {
		return fmt.Errorf("%s must be %d bytes (%d hex chars), got %d bytes", field, wantBytes, wantBytes*2, len(b))
	}
	return nil
}
