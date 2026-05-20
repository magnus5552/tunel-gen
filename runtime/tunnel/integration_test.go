package tunnel

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/proxy"
	"tunnel-gen/dsl"
)

// ── test servers ──────────────────────────────────────────────────────────────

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

// echoServer starts a TCP server that echoes exactly n bytes per connection.
// It does NOT close after echoing — it waits for the client to close so that
// the Relay teardown chain is initiated by the client side, not the server side.
// This avoids a race where the server closes the tunnel before the echo bytes
// arrive at the SOCKS5 client (RST vs FIN on Windows).
func echoServer(t *testing.T, n int) (addr string, stop func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal("echoServer listen:", err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, n)
				if _, err := io.ReadFull(c, buf); err != nil {
					return
				}
				if _, err := c.Write(buf); err != nil {
					return
				}
				// Keep reading until the client closes so we don't trigger
				// a server-side RST that would race against the echo delivery.
				io.Copy(io.Discard, c) //nolint:errcheck
			}(conn)
		}
	}()
	return ln.Addr().String(), func() { ln.Close() }
}

// lineServer sends one fixed string per connection and keeps the connection
// open until the client closes it.
func lineServer(t *testing.T, line string) (addr string, stop func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal("lineServer listen:", err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				io.WriteString(c, line)     //nolint:errcheck
				io.Copy(io.Discard, c)      //nolint:errcheck
			}(conn)
		}
	}()
	return ln.Addr().String(), func() { ln.Close() }
}

// ── tunnel helpers ────────────────────────────────────────────────────────────

// rawTCPConfig builds a minimal raw-TCP + Noise-NN DSL config.
func rawTCPConfig(serverPort int) *dsl.Config {
	return &dsl.Config{
		Protocol: "integration-test",
		Version:  1,
		Transport: dsl.TransportConf{
			Type: "raw-tcp",
			Host: "127.0.0.1",
			Port: serverPort,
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

// startServer launches a Server and waits until it is accepting connections.
// Returns a stop function.
func startServer(t *testing.T, cfg *dsl.Config) func() {
	t.Helper()
	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatal("NewServer:", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.Run(ctx) //nolint:errcheck
	}()
	waitForPort(t, cfg.Transport.Port, 2*time.Second)
	return func() {
		cancel()
		// Close a dummy connection to unblock Accept() on context cancellation.
		net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", cfg.Transport.Port)) //nolint:errcheck
		<-done
	}
}

// startClient launches a Client and returns a stop function.
// The listener is created here before the goroutine starts, so the caller
// knows the SOCKS5 port is bound and ready without any polling connection.
func startClient(t *testing.T, cfg *dsl.Config, socks5Addr string) func() {
	t.Helper()
	client, err := NewClient(cfg, socks5Addr)
	if err != nil {
		t.Fatal("NewClient:", err)
	}
	ln, err := net.Listen("tcp", socks5Addr)
	if err != nil {
		t.Fatal("listen socks5:", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		client.serve(ctx, ln) //nolint:errcheck
	}()
	// ln is already bound — no waitForPort needed.
	return func() {
		cancel()
		net.Dial("tcp", socks5Addr) //nolint:errcheck
		<-done
	}
}

// waitForPort polls until port accepts a connection or timeout.
func waitForPort(t *testing.T, port int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 50*time.Millisecond)
		if err == nil {
			c.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("port %d not ready within %s", port, timeout)
}

func parsePort(addr string) int {
	_, portStr, _ := net.SplitHostPort(addr)
	var p int
	fmt.Sscanf(portStr, "%d", &p)
	return p
}

// socks5Dial connects through the SOCKS5 proxy at proxyAddr to targetHost:targetPort.
// Uses golang.org/x/net/proxy — the same package family as the rest of the project.
func socks5Dial(t *testing.T, proxyAddr, targetHost string, targetPort int) net.Conn {
	t.Helper()
	d, err := proxy.SOCKS5("tcp", proxyAddr, nil, proxy.Direct)
	if err != nil {
		t.Fatal("socks5 dialer:", err)
	}
	conn, err := d.Dial("tcp", fmt.Sprintf("%s:%d", targetHost, targetPort))
	if err != nil {
		t.Fatal("socks5 dial:", err)
	}
	return conn
}

// ── integration tests ─────────────────────────────────────────────────────────

// TestIntegration_EchoRoundtrip verifies the full data path:
//   test → SOCKS5 → tunnel client → tunnel server → echo server → back
//
// The test closes the SOCKS5 connection after reading the echo, which triggers
// the Relay teardown from the client side and avoids a race on Windows where a
// server-side close sends RST before the echo bytes reach the SOCKS5 client.
func TestIntegration_EchoRoundtrip(t *testing.T) {
	const msg = "hello, tunnel-gen!\n"
	echoAddr, stopEcho := echoServer(t, len(msg))
	defer stopEcho()
	echoHost, echoPortStr, _ := net.SplitHostPort(echoAddr)
	var echoPort int
	fmt.Sscanf(echoPortStr, "%d", &echoPort)

	serverPort := freePort(t)
	socks5Addr := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	cfg := rawTCPConfig(serverPort)

	defer startServer(t, cfg)()
	defer startClient(t, cfg, socks5Addr)()

	conn := socks5Dial(t, socks5Addr, echoHost, echoPort)
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second)) //nolint:errcheck

	if _, err := io.WriteString(conn, msg); err != nil {
		t.Fatal("write:", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal("read:", err)
	}
	if string(got) != msg {
		t.Errorf("echo mismatch:\n  sent: %q\n   got: %q", msg, got)
	}
}

// TestIntegration_MultipleRequests verifies concurrent SOCKS5 connections.
func TestIntegration_MultipleRequests(t *testing.T) {
	const greeting = "pong-from-server\n"
	lineAddr, stopLine := lineServer(t, greeting)
	defer stopLine()
	lineHost, linePortStr, _ := net.SplitHostPort(lineAddr)
	var linePort int
	fmt.Sscanf(linePortStr, "%d", &linePort)

	serverPort := freePort(t)
	socks5Addr := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	cfg := rawTCPConfig(serverPort)

	defer startServer(t, cfg)()
	defer startClient(t, cfg, socks5Addr)()

	const N = 5
	errs := make(chan error, N)
	for i := 0; i < N; i++ {
		go func() {
			conn := socks5Dial(t, socks5Addr, lineHost, linePort)
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(5 * time.Second)) //nolint:errcheck

			buf := make([]byte, len(greeting))
			if _, err := io.ReadFull(conn, buf); err != nil {
				errs <- fmt.Errorf("read: %w", err)
				return
			}
			if string(buf) != greeting {
				errs <- fmt.Errorf("got %q, want %q", buf, greeting)
				return
			}
			errs <- nil
		}()
	}
	for i := 0; i < N; i++ {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
}

// TestIntegration_LargePayload sends 64 KiB through the tunnel and back.
func TestIntegration_LargePayload(t *testing.T) {
	const size = 64 * 1024
	echoAddr, stopEcho := echoServer(t, size)
	defer stopEcho()
	echoHost, echoPortStr, _ := net.SplitHostPort(echoAddr)
	var echoPort int
	fmt.Sscanf(echoPortStr, "%d", &echoPort)

	serverPort := freePort(t)
	socks5Addr := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	cfg := rawTCPConfig(serverPort)

	defer startServer(t, cfg)()
	defer startClient(t, cfg, socks5Addr)()

	conn := socks5Dial(t, socks5Addr, echoHost, echoPort)
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second)) //nolint:errcheck

	payload := []byte(strings.Repeat("Z", size))
	if _, err := conn.Write(payload); err != nil {
		t.Fatal("write:", err)
	}
	got := make([]byte, size)
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal("read:", err)
	}
	if string(got) != string(payload) {
		t.Errorf("payload mismatch: sent %d bytes, got %d bytes", size, len(got))
	}
}

// TestIntegration_NoiseXXpsk3 runs the echo test with XXpsk3 + random padding.
func TestIntegration_NoiseXXpsk3(t *testing.T) {
	const msg = "xxpsk3 test message!"
	echoAddr, stopEcho := echoServer(t, len(msg))
	defer stopEcho()
	echoHost, echoPortStr, _ := net.SplitHostPort(echoAddr)
	var echoPort int
	fmt.Sscanf(echoPortStr, "%d", &echoPort)

	const psk = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
	serverPort := freePort(t)
	socks5Addr := fmt.Sprintf("127.0.0.1:%d", freePort(t))

	cfg := rawTCPConfig(serverPort)
	cfg.Handshake = dsl.HandshakeConf{
		Type: "noise",
		Noise: dsl.NoiseConf{
			Pattern:     "XXpsk3",
			CipherSuite: "25519:ChaChaPoly:BLAKE2s",
			LocalKey:    "generate",
			PSK:         psk,
		},
	}
	cfg.Padding = dsl.PaddingConf{Mode: "random", RandomMin: 64, RandomMax: 512}

	defer startServer(t, cfg)()
	defer startClient(t, cfg, socks5Addr)()

	conn := socks5Dial(t, socks5Addr, echoHost, echoPort)
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second)) //nolint:errcheck

	if _, err := io.WriteString(conn, msg); err != nil {
		t.Fatal("write:", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal("read:", err)
	}
	if string(got) != msg {
		t.Errorf("echo mismatch: got %q", got)
	}
}

// TestIntegration_CustomHandshake runs the echo test with a custom handshake.
// Steps are symmetric (both sides send then receive) which works over TCP
// because both writes are buffered simultaneously.
func TestIntegration_CustomHandshake(t *testing.T) {
	const msg = "custom handshake works"
	echoAddr, stopEcho := echoServer(t, len(msg))
	defer stopEcho()
	echoHost, echoPortStr, _ := net.SplitHostPort(echoAddr)
	var echoPort int
	fmt.Sscanf(echoPortStr, "%d", &echoPort)

	serverPort := freePort(t)
	socks5Addr := fmt.Sprintf("127.0.0.1:%d", freePort(t))

	cfg := rawTCPConfig(serverPort)
	cfg.Handshake = dsl.HandshakeConf{
		Type: "custom",
		// Both sides: send the same fixed 8 bytes, receive 8 bytes.
		// Because the payload is fixed (no {{rand}}), both sides accumulate
		// the same transcript bytes in the same order, so the derived keys match.
		// TCP buffers both writes simultaneously so there is no deadlock.
		Steps: []dsl.CustomStep{
			{Type: "send", Payload: "deadc0de01020304"},
			{Type: "recv", Length: 8},
			{Type: "derive", DeriveAs: "session_key"},
		},
	}

	defer startServer(t, cfg)()
	defer startClient(t, cfg, socks5Addr)()

	conn := socks5Dial(t, socks5Addr, echoHost, echoPort)
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second)) //nolint:errcheck

	if _, err := io.WriteString(conn, msg); err != nil {
		t.Fatal("write:", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal("read:", err)
	}
	if string(got) != msg {
		t.Errorf("echo mismatch: got %q", got)
	}
}

// ── TLS helpers ───────────────────────────────────────────────────────────────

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

	cf, _ := os.Create(certFile)
	pem.Encode(cf, &pem.Block{Type: "CERTIFICATE", Bytes: certDER}) //nolint:errcheck
	cf.Close()

	keyDER, _ := x509.MarshalECPrivateKey(key)
	kf, _ := os.Create(keyFile)
	pem.Encode(kf, &pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}) //nolint:errcheck
	kf.Close()

	return certFile, keyFile
}

// tlsConfigs builds a matching pair of server / client DSL configs for TLS
// transport over a Noise-NN handshake. The server config carries the cert and
// key; the client config uses the given fingerprint and skips cert verification.
func tlsConfigs(certFile, keyFile string, port int, fingerprint, version string) (serverCfg, clientCfg *dsl.Config) {
	serverCfg = rawTCPConfig(port)
	serverCfg.Transport = dsl.TransportConf{
		Type: "tls",
		Host: "127.0.0.1",
		Port: port,
		TLS: dsl.TLSConf{
			CertFile: certFile,
			KeyFile:  keyFile,
			Version:  version,
		},
	}

	clientCfg = rawTCPConfig(port)
	clientCfg.Transport = dsl.TransportConf{
		Type: "tls",
		Host: "127.0.0.1",
		Port: port,
		TLS: dsl.TLSConf{
			Fingerprint: fingerprint,
			Insecure:    true,
			Version:     version,
		},
	}
	return serverCfg, clientCfg
}

// ── TLS integration test ──────────────────────────────────────────────────────

// TestIntegration_TLSTransport verifies the full data path over TLS transport
// for several fingerprint / version combinations:
//
//	test -> SOCKS5 -> tunnel client -> TLS -> Noise-NN -> tunnel server -> echo server -> back
func TestIntegration_TLSTransport(t *testing.T) {
	certFile, keyFile := selfSignedCert(t)
	const msg = "hello over tls!\n"

	tests := []struct {
		name          string
		fingerprint   string // "" / "go" = standard crypto/tls; otherwise uTLS
		version       string // client TLS version: "" = 1.3 default, "1.2" = cap at 1.2
		serverVersion string // overrides server version (empty = same as version)
	}{
		{name: "go-tls13"},
		{name: "go-tls12", version: "1.2"},
		{name: "chrome-120", fingerprint: "chrome-120"},
		{name: "firefox-120", fingerprint: "firefox-120"},
		// HelloRandomized can pick any TLS version including 1.2, so the server
		// must accept TLS 1.2+ (serverVersion="1.2" lifts the TLS 1.3 minimum).
		{name: "random-fp", fingerprint: "random", serverVersion: "1.2"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			echoAddr, stopEcho := echoServer(t, len(msg))
			defer stopEcho()
			echoHost, echoPortStr, _ := net.SplitHostPort(echoAddr)
			var echoPort int
			fmt.Sscanf(echoPortStr, "%d", &echoPort)

			serverPort := freePort(t)
			socks5Addr := fmt.Sprintf("127.0.0.1:%d", freePort(t))

			serverCfg, clientCfg := tlsConfigs(certFile, keyFile, serverPort, tc.fingerprint, tc.version)
			if tc.serverVersion != "" {
				serverCfg.Transport.TLS.Version = tc.serverVersion
			}

			defer startServer(t, serverCfg)()
			defer startClient(t, clientCfg, socks5Addr)()

			conn := socks5Dial(t, socks5Addr, echoHost, echoPort)
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(5 * time.Second)) //nolint:errcheck

			if _, err := io.WriteString(conn, msg); err != nil {
				t.Fatal("write:", err)
			}
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(conn, got); err != nil {
				t.Fatal("read:", err)
			}
			if string(got) != msg {
				t.Errorf("echo mismatch: got %q, want %q", got, msg)
			}
		})
	}
}
