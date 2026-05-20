package transport

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"tunnel-gen/dsl"
)

// ── helpers ───────────────────────────────────────────────────────────────────

// selfSignedCert generates a self-signed ECDSA-P256 certificate for 127.0.0.1,
// writes PEM files to t.TempDir(), and returns (certFile, keyFile).
func selfSignedCert(t *testing.T) (certFile, keyFile string) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal("generate key:", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal("create cert:", err)
	}

	dir := t.TempDir()
	certFile = filepath.Join(dir, "cert.pem")
	keyFile = filepath.Join(dir, "key.pem")

	cf, err := os.Create(certFile)
	if err != nil {
		t.Fatal(err)
	}
	pem.Encode(cf, &pem.Block{Type: "CERTIFICATE", Bytes: certDER}) //nolint:errcheck
	cf.Close()

	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	kf, err := os.Create(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	pem.Encode(kf, &pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}) //nolint:errcheck
	kf.Close()

	return certFile, keyFile
}

// freePort returns an unused TCP port on 127.0.0.1.
func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal("freePort:", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

// acceptOne accepts one connection from ln, completes the TLS handshake
// (so the server side is ready before the caller receives the conn), and
// sends it on the returned channel.
func acceptOne(t *testing.T, ln net.Listener) <-chan net.Conn {
	t.Helper()
	ch := make(chan net.Conn, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			t.Logf("Accept: %v", err)
			close(ch)
			return
		}
		// Force the server-side TLS handshake so that the client's Dial
		// (which blocks until ServerHello) can complete before we send the
		// conn to the caller.
		if tlsConn, ok := conn.(*tls.Conn); ok {
			if err := tlsConn.Handshake(); err != nil {
				t.Logf("server TLS handshake: %v", err)
				conn.Close()
				close(ch)
				return
			}
		}
		ch <- conn
	}()
	return ch
}

// ── tests ─────────────────────────────────────────────────────────────────────

func TestTLSTransport(t *testing.T) {
	certFile, keyFile := selfSignedCert(t)

	tests := []struct {
		name          string
		fingerprint   string   // "" / "go" = standard crypto/tls; otherwise uTLS
		version       string   // both sides: "" = TLS 1.3 default; "1.2" = TLS 1.2
		serverVersion string   // overrides version for the server only (empty = use version)
		alpn          []string // advertised by both sides
		wantALPN      string   // expected negotiated ALPN (empty = skip check)
		wantVersion   uint16   // expected TLS version (0 = skip check)
	}{
		// Standard Go TLS
		{name: "go-tls13", wantVersion: tls.VersionTLS13},
		{name: "go-tls12", version: "1.2", wantVersion: tls.VersionTLS12},
		{name: "go-alpn-h2", alpn: []string{"h2", "http/1.1"}, wantALPN: "h2"},

		// uTLS browser fingerprints — verify that the TLS handshake succeeds
		// against a standard crypto/tls server.
		{name: "chrome-120", fingerprint: "chrome-120"},
		{name: "firefox-120", fingerprint: "firefox-120"},
		{name: "safari-17", fingerprint: "safari-17"},
		// HelloRandomized can pick any TLS version including 1.2, so the server
		// must accept TLS 1.2+ (serverVersion="1.2" lifts the TLS 1.3 minimum).
		{name: "random-fp", fingerprint: "random", serverVersion: "1.2"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			port := freePort(t)

			srvVersion := tc.version
			if tc.serverVersion != "" {
				srvVersion = tc.serverVersion
			}

			serverCfg := &dsl.TransportConf{
				Type: "tls",
				Host: "127.0.0.1",
				Port: port,
				TLS: dsl.TLSConf{
					CertFile: certFile,
					KeyFile:  keyFile,
					ALPN:     tc.alpn,
					Version:  srvVersion,
				},
			}
			clientCfg := &dsl.TransportConf{
				Type: "tls",
				Host: "127.0.0.1",
				Port: port,
				TLS: dsl.TLSConf{
					Fingerprint: tc.fingerprint,
					Insecure:    true,
					ALPN:        tc.alpn,
					Version:     tc.version,
				},
			}

			ln, err := NewTLS(serverCfg).Listen()
			if err != nil {
				t.Fatal("Listen:", err)
			}
			defer ln.Close()

			srvCh := acceptOne(t, ln)

			clientConn, err := NewTLS(clientCfg).Dial(context.Background())
			if err != nil {
				t.Fatal("Dial:", err)
			}
			defer clientConn.Close()

			srvConn, ok := <-srvCh
			if !ok {
				t.Fatal("Accept failed")
			}
			defer srvConn.Close()

			// Verify negotiated TLS version and ALPN from the server side.
			if tc.wantVersion != 0 || tc.wantALPN != "" {
				tlsConn, ok := srvConn.(*tls.Conn)
				if !ok {
					t.Fatal("accepted conn is not *tls.Conn")
				}
				state := tlsConn.ConnectionState()
				if tc.wantVersion != 0 && state.Version != tc.wantVersion {
					t.Errorf("TLS version = 0x%04x, want 0x%04x", state.Version, tc.wantVersion)
				}
				if tc.wantALPN != "" && state.NegotiatedProtocol != tc.wantALPN {
					t.Errorf("ALPN = %q, want %q", state.NegotiatedProtocol, tc.wantALPN)
				}
			}

			// Data roundtrip: client → server → client.
			const msg = "tls transport ok"
			go func() {
				buf := make([]byte, len(msg))
				io.ReadFull(srvConn, buf) //nolint:errcheck
				srvConn.Write(buf)        //nolint:errcheck
			}()

			if _, err := io.WriteString(clientConn, msg); err != nil {
				t.Fatal("Write:", err)
			}
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(clientConn, got); err != nil {
				t.Fatal("ReadFull:", err)
			}
			if string(got) != msg {
				t.Errorf("roundtrip: got %q, want %q", got, msg)
			}
		})
	}
}
