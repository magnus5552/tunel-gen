// Package fallback implements active-probe resistance for tunnel-gen servers.
// When an incoming connection fails the handshake check, the server transparently
// proxies it to a real web service so that censors cannot distinguish the tunnel
// server from a legitimate HTTPS server by probing it.
package fallback

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"time"

	"tunnel-gen/dsl"
)

// Handler handles connections that failed the tunnel handshake.
type Handler interface {
	// Serve takes over the connection and responds as a legitimate server would.
	// It is responsible for closing conn.
	Serve(conn net.Conn) error
}

// ── Reverse-proxy fallback ────────────────────────────────────────────────────

// ReverseProxy proxies the raw TCP connection to a real upstream server.
// It works at the TCP layer (not HTTP layer), so it is transparent to the
// upstream server's TLS certificate and content.
type ReverseProxy struct {
	target *url.URL
}

// NewReverseProxy creates a ReverseProxy that relays to the given URL.
func NewReverseProxy(target string) (*ReverseProxy, error) {
	u, err := url.Parse(target)
	if err != nil {
		return nil, fmt.Errorf("fallback: parse target URL %q: %w", target, err)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("fallback: target URL has no host: %q", target)
	}
	return &ReverseProxy{target: u}, nil
}

// Serve proxies conn bidirectionally to the upstream host.
func (r *ReverseProxy) Serve(conn net.Conn) error {
	defer conn.Close()

	host := r.target.Host
	if r.target.Port() == "" {
		switch r.target.Scheme {
		case "https":
			host = host + ":443"
		default:
			host = host + ":80"
		}
	}

	upstream, err := net.DialTimeout("tcp", host, 5*time.Second)
	if err != nil {
		return fmt.Errorf("fallback: dial upstream %s: %w", host, err)
	}
	defer upstream.Close()

	done := make(chan struct{}, 2)
	copy := func(dst, src net.Conn) {
		io.Copy(dst, src) //nolint:errcheck
		done <- struct{}{}
	}
	go copy(upstream, conn)
	go copy(conn, upstream)
	<-done
	return nil
}

// ── HTTP reverse-proxy fallback ───────────────────────────────────────────────
// HTTPReverseProxy uses Go's httputil.ReverseProxy for a higher-level proxy
// that preserves HTTP headers. Useful when the server wants to serve as
// a realistic-looking HTTP/1.1 or HTTP/2 backend.

// HTTPHandler wraps an httputil.ReverseProxy as a net.Conn handler.
// It assumes the client has already completed the TLS handshake (so the
// connection is a plaintext HTTP stream at this point).
type HTTPHandler struct {
	rp *httputil.ReverseProxy
}

func NewHTTPProxy(target string) (*HTTPHandler, error) {
	u, err := url.Parse(target)
	if err != nil {
		return nil, fmt.Errorf("fallback http proxy: %w", err)
	}
	rp := httputil.NewSingleHostReverseProxy(u)
	rp.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
	}
	return &HTTPHandler{rp: rp}, nil
}

func (h *HTTPHandler) Serve(conn net.Conn) error {
	defer conn.Close()
	srv := &http.Server{
		Handler:      h.rp,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 30 * time.Second,
	}
	ln := &singleConnListener{conn: conn}
	return srv.Serve(ln)
}

// singleConnListener wraps a single net.Conn as a net.Listener.
type singleConnListener struct {
	conn   net.Conn
	served bool
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	if l.served {
		// Block forever after the first accept to keep http.Server alive.
		select {}
	}
	l.served = true
	return l.conn, nil
}
func (l *singleConnListener) Close() error          { return nil }
func (l *singleConnListener) Addr() net.Addr        { return l.conn.LocalAddr() }

// ── Static fallback ───────────────────────────────────────────────────────────

// StaticHandler returns a simple static HTTP response from a file.
type StaticHandler struct {
	body []byte
}

func NewStaticHandler(body []byte) *StaticHandler {
	return &StaticHandler{body: body}
}

func (s *StaticHandler) Serve(conn net.Conn) error {
	defer conn.Close()
	resp := fmt.Sprintf(
		"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		len(s.body), s.body,
	)
	_, err := conn.Write([]byte(resp))
	return err
}

// ── Factory ───────────────────────────────────────────────────────────────────

// New creates a fallback Handler from the DSL config.
// Returns nil if fallback is disabled.
func New(cfg *dsl.FallbackConf) (Handler, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	switch cfg.Mode {
	case "reverse-proxy":
		return NewReverseProxy(cfg.Target)
	case "static":
		body := []byte("<html><body><h1>Welcome</h1></body></html>")
		return NewStaticHandler(body), nil
	default:
		return nil, fmt.Errorf("fallback: unknown mode %q", cfg.Mode)
	}
}
