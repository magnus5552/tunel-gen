// Package dsl defines the YAML DSL schema for tunnel-gen protocol descriptions.
// A single YAML file fully specifies the transport, handshake, crypto,
// padding, timing and fallback behaviour of a generated tunnel protocol.
package dsl

// Config is the root document of a tunnel DSL file.
type Config struct {
	// Protocol is a human-readable name for this protocol variant.
	Protocol string `yaml:"protocol"`
	// Version allows schema evolution; current is 1.
	Version int `yaml:"version"`

	Transport TransportConf `yaml:"transport"`
	Handshake HandshakeConf `yaml:"handshake"`
	Crypto    CryptoConf    `yaml:"crypto"`
	Padding   PaddingConf   `yaml:"padding"`
	Timing    TimingConf    `yaml:"timing"`
	Fallback  FallbackConf  `yaml:"fallback"`
}

// ─────────────────────────────────────────────────────────────────────────────
// Transport
// ─────────────────────────────────────────────────────────────────────────────

// TransportConf controls the network transport used to carry the tunnel.
type TransportConf struct {
	// Type selects the transport: "tls" | "raw-tcp" | "raw-udp"
	// Default: "tls"
	Type string `yaml:"type"`

	// Host is the server address (IP or hostname).
	// Client: address to connect to.
	// Server: address to bind (empty = all interfaces).
	Host string `yaml:"host"`

	// Port is the TCP/UDP port.
	Port int `yaml:"port"`

	// TLS contains TLS-specific settings (used when Type == "tls").
	TLS TLSConf `yaml:"tls"`
}

// TLSConf configures TLS transport behaviour.
type TLSConf struct {
	// Version: "1.2" | "1.3" (default "1.3")
	Version string `yaml:"version"`

	// Fingerprint selects the uTLS ClientHello fingerprint.
	// Options: "chrome-120" | "firefox-120" | "safari-17" | "go" | "random"
	// Default: "go" (standard Go crypto/tls)
	Fingerprint string `yaml:"fingerprint"`

	// ALPN is the list of application-layer protocol names offered.
	// e.g. ["h2", "http/1.1"]
	ALPN []string `yaml:"alpn"`

	// SNI overrides the Server Name Indication field in ClientHello.
	// Leave empty to use the server hostname.
	SNI string `yaml:"sni"`

	// CertFile / KeyFile are PEM paths for the server certificate and key.
	// Required on the server side when Type == "tls".
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`

	// Insecure skips server certificate verification (testing only).
	Insecure bool `yaml:"insecure"`
}

// ─────────────────────────────────────────────────────────────────────────────
// Handshake
// ─────────────────────────────────────────────────────────────────────────────

// HandshakeConf selects and configures the authentication / key-exchange layer.
type HandshakeConf struct {
	// Type selects the handshake engine:
	//   "noise"     – Noise Protocol Framework pattern (recommended)
	//   "tls-token" – auth token embedded in TLS ClientHello session ticket
	//   "custom"    – explicit byte-level step sequence
	//   "none"      – no additional handshake (tunnel uses transport keys only)
	// Default: "noise"
	Type string `yaml:"type"`

	Noise    NoiseConf    `yaml:"noise"`
	TLSToken TLSTokenConf `yaml:"tls_token"`

	// Steps defines the handshake sequence when Type == "custom".
	Steps []CustomStep `yaml:"steps"`
}

// NoiseConf configures a Noise Protocol Framework handshake.
// See https://noiseprotocol.org/noise.html for pattern semantics.
type NoiseConf struct {
	// Pattern selects the Noise handshake pattern, e.g.:
	//   "XX"      – mutual anonymous auth (both sides exchange static keys)
	//   "IK"      – initiator knows responder's static key beforehand
	//   "NK"      – initiator anonymous, responder has static key
	//   "NN"      – no static keys, ephemeral DH only
	//   "IKpsk2"  – IK with PSK injected at message 2 (WireGuard-style)
	//   "XXpsk3"  – XX with PSK at end (obfs4-style mix)
	//   "NNpsk0"  – NN with PSK at message 0
	//   "NNpsk2"  – NN with PSK at message 2
	// Default: "IKpsk2"
	Pattern string `yaml:"pattern"`

	// CipherSuite selects DH + cipher + hash for Noise:
	//   "25519:ChaChaPoly:BLAKE2s"  (default, WireGuard-compatible)
	//   "25519:AESGCM:SHA256"
	//   "25519:ChaChaPoly:SHA256"
	CipherSuite string `yaml:"cipher_suite"`

	// Prologue is additional data mixed into the handshake hash (hex-encoded).
	// Both sides must supply the same prologue.
	Prologue string `yaml:"prologue"`

	// PSK is the pre-shared key for psk-pattern variants (hex-encoded, 32 bytes).
	// Required when Pattern contains "psk".
	PSK string `yaml:"psk"`

	// LocalKey is the local static Curve25519 private key (hex-encoded, 32 bytes).
	// Use "generate" to auto-generate on every run (useful for testing).
	// Leave empty on the initiator side for patterns that don't use static keys (NN, NK).
	LocalKey string `yaml:"local_key"`

	// RemoteKey is the remote party's static Curve25519 public key (hex-encoded, 32 bytes).
	// Required for I-patterns (initiator knows remote static key) and K-patterns.
	RemoteKey string `yaml:"remote_key"`
}

// TLSTokenConf configures the TLS-session-ticket auth token mechanism.
// The client embeds a cryptographic token derived from the PSK into the
// TLS ClientHello session_ticket extension before the TLS handshake completes.
// The server validates the token; on failure it proxies to the fallback target.
type TLSTokenConf struct {
	// Field names the ClientHello extension used to carry the token:
	//   "session_ticket" (default)
	Field string `yaml:"field"`

	// KDF for token derivation:
	//   "hkdf-sha256" (default)
	KDF string `yaml:"kdf"`

	// PSK is the pre-shared symmetric key (hex-encoded, 32 bytes).
	PSK string `yaml:"psk"`

	// Length is the token size in bytes (default 48).
	Length int `yaml:"length"`
}

// CustomStep describes one step in a custom handshake sequence.
type CustomStep struct {
	// Type selects the step action:
	//   "send"   – write a fixed payload to the connection
	//   "recv"   – read N bytes and optionally validate them
	//   "derive" – derive a sub-key from accumulated state and name it
	//   "sleep"  – wait DelayMs milliseconds (for timing-based auth)
	Type string `yaml:"type"`

	// Payload is a hex-encoded byte string sent for "send" steps.
	// Supports the following template tokens:
	//   {{rand:N}}   – N random bytes
	//   {{time:8}}   – current Unix timestamp as 8-byte little-endian
	//   {{hmac:key}} – HMAC-SHA256 of the PSK with the named key
	Payload string `yaml:"payload"`

	// Length specifies how many bytes to read for "recv" steps.
	Length int `yaml:"length"`

	// Validate is a hex prefix that the received bytes must start with.
	// Leave empty to accept any response.
	Validate string `yaml:"validate"`

	// DeriveAs names the variable for the derived key in "derive" steps.
	DeriveAs string `yaml:"derive_as"`

	// DelayMs is the sleep duration for "sleep" steps.
	DelayMs int `yaml:"delay_ms"`
}

// ─────────────────────────────────────────────────────────────────────────────
// Crypto
// ─────────────────────────────────────────────────────────────────────────────

// CryptoConf controls the symmetric crypto used for data-phase encryption.
// When the handshake is Noise, these settings are ignored for the data phase
// (Noise's CipherState is used directly). For other handshake types, the
// session key is derived via KDF and the AEAD below is used.
type CryptoConf struct {
	// AEAD selects the authenticated encryption algorithm:
	//   "chacha20-poly1305" (default)
	//   "aes-256-gcm"
	AEAD string `yaml:"aead"`

	// KDF selects the key derivation function used outside of Noise:
	//   "hkdf-sha256" (default)
	//   "hkdf-sha512"
	KDF string `yaml:"kdf"`
}

// ─────────────────────────────────────────────────────────────────────────────
// Padding
// ─────────────────────────────────────────────────────────────────────────────

// PaddingConf configures packet-length obfuscation.
// Padding is applied to plaintext frames before AEAD encryption.
type PaddingConf struct {
	// Mode:
	//   "none"   – no padding (default)
	//   "fixed"  – pad every frame to exactly FixedSize bytes
	//   "random" – pad to a uniformly random size in [RandomMin, RandomMax]
	//   "mimicry"– pad to match an empirical length histogram (Profile)
	Mode string `yaml:"mode"`

	// FixedSize is the target frame size for mode=="fixed" (bytes).
	FixedSize int `yaml:"fixed_size"`

	// RandomMin / RandomMax bound the range for mode=="random" (bytes).
	RandomMin int `yaml:"random_min"`
	RandomMax int `yaml:"random_max"`

	// Profile names a built-in or file-based length histogram for mode=="mimicry".
	// Built-in profiles: "chrome-browsing", "video-streaming", "ssh-interactive"
	Profile string `yaml:"profile"`
}

// ─────────────────────────────────────────────────────────────────────────────
// Timing
// ─────────────────────────────────────────────────────────────────────────────

// TimingConf configures inter-packet delay obfuscation.
type TimingConf struct {
	// Mode:
	//   "none"  – send immediately (default)
	//   "batch" – buffer writes and flush every BatchIntervalMs milliseconds
	//   "delay" – add a random delay in [DelayMinMs, DelayMaxMs] before each send
	Mode string `yaml:"mode"`

	// BatchIntervalMs is the flush period for mode=="batch".
	BatchIntervalMs int `yaml:"batch_interval_ms"`

	// DelayMinMs / DelayMaxMs bound the random delay for mode=="delay".
	DelayMinMs int `yaml:"delay_min_ms"`
	DelayMaxMs int `yaml:"delay_max_ms"`
}

// ─────────────────────────────────────────────────────────────────────────────
// Fallback
// ─────────────────────────────────────────────────────────────────────────────

// FallbackConf controls active-probe resistance on the server side.
// When an incoming connection fails the handshake check, the server
// transparently proxies to a legitimate-looking destination instead of
// closing the connection or sending an error.
type FallbackConf struct {
	// Enabled switches fallback on or off.
	Enabled bool `yaml:"enabled"`

	// Mode:
	//   "reverse-proxy" – proxy to Target URL (default when Enabled)
	//   "static"        – serve a static HTML page from Target file path
	Mode string `yaml:"mode"`

	// Target is the URL for reverse-proxy mode or file path for static mode.
	// Example: "https://www.microsoft.com"
	Target string `yaml:"target"`
}
