package dsl

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadConfig_Examples(t *testing.T) {
	examples, err := filepath.Glob("../examples/*.yaml")
	if err != nil || len(examples) == 0 {
		t.Skip("no example configs found")
	}
	for _, path := range examples {
		t.Run(filepath.Base(path), func(t *testing.T) {
			cfg, err := LoadConfig(path)
			if err != nil {
				t.Fatalf("LoadConfig(%q): %v", path, err)
			}
			if cfg.Protocol == "" {
				t.Error("protocol name is empty after load")
			}
		})
	}
}

func TestLoadConfig_Defaults(t *testing.T) {
	f, err := os.CreateTemp("", "tunnel-*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(f.Name())
	f.WriteString(`
protocol: test-defaults
transport:
  port: 1234
handshake:
  type: none
`)
	f.Close()

	cfg, err := LoadConfig(f.Name())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Transport.Type != "tls" {
		t.Errorf("default transport.type: got %q, want %q", cfg.Transport.Type, "tls")
	}
	if cfg.Transport.TLS.Fingerprint != "go" {
		t.Errorf("default fingerprint: got %q, want %q", cfg.Transport.TLS.Fingerprint, "go")
	}
	if cfg.Crypto.AEAD != "chacha20-poly1305" {
		t.Errorf("default aead: got %q", cfg.Crypto.AEAD)
	}
	if cfg.Padding.Mode != "none" {
		t.Errorf("default padding.mode: got %q", cfg.Padding.Mode)
	}
}

func TestValidate_BadTransportType(t *testing.T) {
	f, err := os.CreateTemp("", "tunnel-*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(f.Name())
	f.WriteString(`
protocol: bad
transport:
  type: websocket
  port: 1234
`)
	f.Close()
	_, err = LoadConfig(f.Name())
	if err == nil {
		t.Fatal("expected validation error for unknown transport type")
	}
}

func TestValidate_BadPort(t *testing.T) {
	f, err := os.CreateTemp("", "tunnel-*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(f.Name())
	f.WriteString(`
protocol: bad
transport:
  port: 99999
`)
	f.Close()
	_, err = LoadConfig(f.Name())
	if err == nil {
		t.Fatal("expected validation error for port > 65535")
	}
}
