package tunnel

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"time"

	"tunnel-gen/dsl"
	"tunnel-gen/runtime/fallback"
	"tunnel-gen/runtime/handshake"
	"tunnel-gen/runtime/padding"
	"tunnel-gen/runtime/timing"
	"tunnel-gen/runtime/transport"
)

// Server runs the tunnel server side.
// It listens for incoming tunnel connections, performs the handshake,
// reads the target address, dials the target, and relays traffic.
type Server struct {
	cfg      *dsl.Config
	tr       transport.Transport
	hs       handshake.Handshaker
	pad      padding.Engine
	tim      timing.Engine
	fallback fallback.Handler // may be nil
}

// NewServer constructs a Server from a DSL config.
func NewServer(cfg *dsl.Config) (*Server, error) {
	tr, err := transport.NewTransport(&cfg.Transport)
	if err != nil {
		return nil, err
	}
	hs, err := handshake.NewHandshaker(&cfg.Handshake)
	if err != nil {
		return nil, err
	}
	pad, err := padding.New(&cfg.Padding)
	if err != nil {
		return nil, err
	}
	tim, err := timing.New(&cfg.Timing)
	if err != nil {
		return nil, err
	}
	fb, err := fallback.New(&cfg.Fallback)
	if err != nil {
		return nil, err
	}
	return &Server{
		cfg:      cfg,
		tr:       tr,
		hs:       hs,
		pad:      pad,
		tim:      tim,
		fallback: fb,
	}, nil
}

// Run starts the listener and blocks until ctx is cancelled.
func (s *Server) Run(ctx context.Context) error {
	ln, err := s.tr.Listen()
	if err != nil {
		return fmt.Errorf("server: listen: %w", err)
	}
	defer ln.Close()
	log.Printf("[server] listening on :%d (protocol=%s, handshake=%s)",
		s.cfg.Transport.Port, s.cfg.Protocol, s.cfg.Handshake.Type)

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return ctx.Err()
			default:
				log.Printf("[server] accept error: %v", err)
				time.Sleep(10 * time.Millisecond)
				continue
			}
		}
		go s.handleConn(conn)
	}
}

// handleConn processes one incoming connection.
func (s *Server) handleConn(conn net.Conn) {
	defer conn.Close()

	// Set a generous deadline for the handshake phase
	conn.SetDeadline(time.Now().Add(15 * time.Second)) //nolint:errcheck

	res, err := s.hs.Respond(conn)
	if err != nil {
		if handshake.IsFallback(err) {
			s.serveFallback(conn)
			return
		}
		log.Printf("[server] handshake error from %s: %v", conn.RemoteAddr(), err)
		return
	}

	// Handshake succeeded – clear deadline for data phase
	conn.SetDeadline(time.Time{}) //nolint:errcheck

	fc, err := NewFrameConn(conn, res, s.cfg, s.pad, s.tim)
	if err != nil {
		log.Printf("[server] frame conn: %v", err)
		return
	}

	// Read destination address sent by the client
	destFrame, err := fc.ReadMsg()
	if err != nil {
		log.Printf("[server] read dest: %v", err)
		return
	}
	dest, err := parseDestFrame(destFrame)
	if err != nil {
		log.Printf("[server] parse dest: %v", err)
		return
	}
	log.Printf("[server] tunnel → %s (from %s)", dest, conn.RemoteAddr())

	// Dial the actual destination
	target, err := net.DialTimeout("tcp", dest, 10*time.Second)
	if err != nil {
		log.Printf("[server] dial %s: %v", dest, err)
		// Send error ACK
		fc.WriteMsg([]byte{0x01}) //nolint:errcheck
		return
	}
	defer target.Close()

	// Send success ACK
	if err := fc.WriteMsg([]byte{0x00}); err != nil {
		log.Printf("[server] send ack: %v", err)
		return
	}

	// Relay traffic between the tunnel and the target
	Relay(fc, target, 32*1024)
}

// serveFallback handles connections that failed the handshake check.
func (s *Server) serveFallback(conn net.Conn) {
	if s.fallback == nil {
		// No fallback configured – just drop silently.
		return
	}
	if err := s.fallback.Serve(conn); err != nil {
		log.Printf("[server] fallback error: %v", err)
	}
}

// parseDestFrame decodes the destination frame written by the client.
// Format: [2 bytes big-endian length] [UTF-8 "host:port"]
func parseDestFrame(frame []byte) (string, error) {
	if len(frame) < 2 {
		return "", fmt.Errorf("dest frame too short")
	}
	n := int(frame[0])<<8 | int(frame[1])
	if n+2 > len(frame) {
		return "", fmt.Errorf("dest frame length mismatch: n=%d len=%d", n, len(frame))
	}
	dest := string(frame[2 : 2+n])
	if dest == "" {
		return "", fmt.Errorf("empty destination")
	}
	return dest, nil
}

// ── Benchmark helper ──────────────────────────────────────────────────────────

// BenchmarkRelay is a simple loopback benchmark that establishes a tunnel
// between two in-process endpoints and measures throughput + latency.
// Useful for quick sanity-checks without a real network.
func BenchmarkRelay(cfg *dsl.Config, payloadBytes int) error {
	serverLn, clientConn, err := inProcessPipe()
	if err != nil {
		return err
	}

	// Run server in background
	errCh := make(chan error, 1)
	go func() {
		srv, _ := serverLn.Accept()
		defer srv.Close()

		hs, _ := handshake.NewHandshaker(&cfg.Handshake)
		pad, _ := padding.New(&cfg.Padding)
		tim, _ := timing.New(&cfg.Timing)

		res, err := hs.Respond(srv)
		if err != nil {
			errCh <- fmt.Errorf("server handshake: %w", err)
			return
		}
		fc, _ := NewFrameConn(srv, res, cfg, pad, tim)

		// Echo server: read one message and echo it back
		msg, err := fc.ReadMsg()
		if err != nil {
			errCh <- fmt.Errorf("server read: %w", err)
			return
		}
		errCh <- fc.WriteMsg(msg)
	}()

	// Client side
	hsC, _ := handshake.NewHandshaker(&cfg.Handshake)
	padC, _ := padding.New(&cfg.Padding)
	timC, _ := timing.New(&cfg.Timing)

	res, err := hsC.Initiate(clientConn)
	if err != nil {
		return fmt.Errorf("client handshake: %w", err)
	}
	fcC, _ := NewFrameConn(clientConn, res, cfg, padC, timC)

	payload := make([]byte, payloadBytes)
	if err := fcC.WriteMsg(payload); err != nil {
		return fmt.Errorf("client send: %w", err)
	}
	got, err := fcC.ReadMsg()
	if err != nil {
		return fmt.Errorf("client recv: %w", err)
	}
	if len(got) != payloadBytes {
		return fmt.Errorf("payload size mismatch: sent %d, got %d", payloadBytes, len(got))
	}

	return <-errCh
}

// inProcessPipe creates a listener + dialled connection for local testing.
func inProcessPipe() (net.Listener, net.Conn, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, nil, err
	}
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		ln.Close()
		return nil, nil, err
	}
	return ln, conn, nil
}

// discard reads and discards all data from r.
func discard(r io.Reader) { io.Copy(io.Discard, r) } //nolint:errcheck
