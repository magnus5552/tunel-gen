package transport

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"

	utls "github.com/refraction-networking/utls"
	"tunnel-gen/dsl"
)

// TLSTransport wraps TCP connections in TLS.
// On the client side it optionally uses uTLS to imitate a browser fingerprint.
// On the server side it uses the standard crypto/tls package.
type TLSTransport struct {
	cfg *dsl.TransportConf
}

// NewTLS creates a TLS transport from the DSL config.
func NewTLS(cfg *dsl.TransportConf) *TLSTransport {
	return &TLSTransport{cfg: cfg}
}

// ── Client-side ──────────────────────────────────────────────────────────────

// Dial opens a TCP connection and performs the TLS handshake.
// If Fingerprint != "go", it uses uTLS to imitate a specific browser.
func (t *TLSTransport) Dial(ctx context.Context) (net.Conn, error) {
	addr := fmt.Sprintf("%s:%d", t.cfg.Host, t.cfg.Port)

	d := &net.Dialer{}
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("tls dial tcp %s: %w", addr, err)
	}

	fp := t.cfg.TLS.Fingerprint
	if fp == "" || fp == "go" {
		return t.standardTLSDial(raw)
	}
	return t.uTLSDial(raw, fp)
}

func (t *TLSTransport) standardTLSDial(raw net.Conn) (net.Conn, error) {
	sni := t.cfg.TLS.SNI
	if sni == "" {
		sni = t.cfg.Host
	}
	cfg := &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: t.cfg.TLS.Insecure, //nolint:gosec
		NextProtos:         t.cfg.TLS.ALPN,
	}
	if t.cfg.TLS.Version == "1.2" {
		cfg.MaxVersion = tls.VersionTLS12
	}
	conn := tls.Client(raw, cfg)
	if err := conn.Handshake(); err != nil {
		raw.Close()
		return nil, fmt.Errorf("tls handshake: %w", err)
	}
	return conn, nil
}

func (t *TLSTransport) uTLSDial(raw net.Conn, fingerprint string) (net.Conn, error) {
	sni := t.cfg.TLS.SNI
	if sni == "" {
		sni = t.cfg.Host
	}
	cfg := &utls.Config{
		ServerName:         sni,
		InsecureSkipVerify: t.cfg.TLS.Insecure, //nolint:gosec
		NextProtos:         t.cfg.TLS.ALPN,
	}

	helloID := fingerprintToHelloID(fingerprint)
	conn := utls.UClient(raw, cfg, helloID)
	if err := conn.Handshake(); err != nil {
		raw.Close()
		return nil, fmt.Errorf("utls handshake (fp=%s): %w", fingerprint, err)
	}
	return conn, nil
}

// fingerprintToHelloID maps DSL fingerprint strings to uTLS ClientHelloIDs.
func fingerprintToHelloID(fp string) utls.ClientHelloID {
	switch fp {
	case "chrome-120":
		return utls.HelloChrome_120
	case "chrome-100":
		return utls.HelloChrome_100
	case "firefox-120":
		return utls.HelloFirefox_120
	case "firefox-105":
		return utls.HelloFirefox_105
	case "safari-17":
		return utls.HelloSafari_16_0 // closest available
	case "random":
		return utls.HelloRandomized
	default:
		return utls.HelloGolang
	}
}

// ── Server-side ──────────────────────────────────────────────────────────────

// Listen starts a TLS listener using the certificate and key from the DSL config.
func (t *TLSTransport) Listen() (net.Listener, error) {
	cert, err := tls.LoadX509KeyPair(t.cfg.TLS.CertFile, t.cfg.TLS.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("tls: load cert/key: %w", err)
	}

	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   t.cfg.TLS.ALPN,
	}
	if t.cfg.TLS.Version != "1.2" {
		cfg.MinVersion = tls.VersionTLS13
	}

	host := t.cfg.Host
	if host == "" {
		host = "0.0.0.0"
	}
	addr := fmt.Sprintf("%s:%d", host, t.cfg.Port)

	ln, err := tls.Listen("tcp", addr, cfg)
	if err != nil {
		return nil, fmt.Errorf("tls listen %s: %w", addr, err)
	}
	return ln, nil
}

// NewTransport is a factory that creates the right Transport from the DSL config.
func NewTransport(cfg *dsl.TransportConf) (Transport, error) {
	switch cfg.Type {
	case "tls":
		return NewTLS(cfg), nil
	case "raw-tcp":
		return NewRawTCP(cfg), nil
	default:
		return nil, fmt.Errorf("transport: unknown type %q", cfg.Type)
	}
}
