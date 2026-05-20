package tunnel

import (
	"testing"

	"tunnel-gen/dsl"
)

func makeNNConfig() *dsl.Config {
	return &dsl.Config{
		Protocol: "test-nn",
		Version:  1,
		Transport: dsl.TransportConf{
			Type: "raw-tcp",
			Port: 9999,
		},
		Handshake: dsl.HandshakeConf{
			Type: "noise",
			Noise: dsl.NoiseConf{
				Pattern:     "NN",
				CipherSuite: "25519:ChaChaPoly:BLAKE2s",
			},
		},
		Crypto:  dsl.CryptoConf{AEAD: "chacha20-poly1305"},
		Padding: dsl.PaddingConf{Mode: "none"},
		Timing:  dsl.TimingConf{Mode: "none"},
	}
}

func TestBenchmarkRelay_NN_SmallPayload(t *testing.T) {
	cfg := makeNNConfig()
	if err := BenchmarkRelay(cfg, 128); err != nil {
		t.Fatalf("BenchmarkRelay (128 B): %v", err)
	}
}

func TestBenchmarkRelay_NN_LargePayload(t *testing.T) {
	cfg := makeNNConfig()
	if err := BenchmarkRelay(cfg, 64*1024); err != nil {
		t.Fatalf("BenchmarkRelay (64 KiB): %v", err)
	}
}

func TestBenchmarkRelay_WithPadding(t *testing.T) {
	cfg := makeNNConfig()
	cfg.Padding = dsl.PaddingConf{Mode: "random", RandomMin: 64, RandomMax: 512}
	if err := BenchmarkRelay(cfg, 256); err != nil {
		t.Fatalf("BenchmarkRelay with random padding: %v", err)
	}
}

func TestBenchmarkRelay_XXpsk3(t *testing.T) {
	const psk = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
	cfg := makeNNConfig()
	cfg.Protocol = "test-xxpsk3"
	cfg.Handshake = dsl.HandshakeConf{
		Type: "noise",
		Noise: dsl.NoiseConf{
			Pattern:     "XXpsk3",
			CipherSuite: "25519:ChaChaPoly:BLAKE2s",
			LocalKey:    "generate",
			PSK:         psk,
		},
	}
	if err := BenchmarkRelay(cfg, 512); err != nil {
		t.Fatalf("BenchmarkRelay XXpsk3: %v", err)
	}
}

func TestBenchmarkRelay_AESGCM(t *testing.T) {
	cfg := makeNNConfig()
	cfg.Crypto.AEAD = "aes-256-gcm"
	// Use custom handshake so raw AEAD path is exercised.
	cfg.Handshake = dsl.HandshakeConf{
		Type: "none",
	}
	if err := BenchmarkRelay(cfg, 256); err != nil {
		t.Fatalf("BenchmarkRelay AES-256-GCM: %v", err)
	}
}
