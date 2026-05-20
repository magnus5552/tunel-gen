package tunnel

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"

	socks5 "github.com/armon/go-socks5"
	"tunnel-gen/dsl"
	"tunnel-gen/runtime/handshake"
	"tunnel-gen/runtime/padding"
	"tunnel-gen/runtime/timing"
	"tunnel-gen/runtime/transport"
)

// Client runs the tunnel client side.
// It exposes a local SOCKS5 proxy: the socks5 library handles the SOCKS5
// protocol, and for each CONNECT request it opens an encrypted tunnel
// connection to the server and returns a FrameConnAdapter as the dialled conn.
type Client struct {
	cfg       *dsl.Config
	transport transport.Transport
	hs        handshake.Handshaker
	pad       padding.Engine
	tim       timing.Engine
	socks5    string
}

// NewClient constructs a Client from a DSL config.
func NewClient(cfg *dsl.Config, socks5Addr string) (*Client, error) {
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
	return &Client{
		cfg:       cfg,
		transport: tr,
		hs:        hs,
		pad:       pad,
		tim:       tim,
		socks5:    socks5Addr,
	}, nil
}

// Run starts the SOCKS5 listener and blocks until ctx is cancelled.
func (c *Client) Run(ctx context.Context) error {
	ln, err := net.Listen("tcp", c.socks5)
	if err != nil {
		return fmt.Errorf("client: listen socks5 %s: %w", c.socks5, err)
	}
	return c.serve(ctx, ln)
}

// serve runs the SOCKS5 server on an already-open listener.
// Extracted so tests can create the listener themselves and know the port is
// bound before the test proceeds — without making a spurious connection.
func (c *Client) serve(ctx context.Context, ln net.Listener) error {
	// Close the listener when context is cancelled to unblock Serve.
	go func() {
		<-ctx.Done()
		ln.Close()
	}()

	srv, err := socks5.New(&socks5.Config{
		Dial: c.dialTunnel,
		// Silence armon's connection-level error log; we emit our own.
		Logger: log.New(io.Discard, "", 0),
	})
	if err != nil {
		ln.Close()
		return fmt.Errorf("client: socks5 init: %w", err)
	}

	log.Printf("[client] SOCKS5 listener on %s → tunnel server %s:%d",
		ln.Addr(), c.cfg.Transport.Host, c.cfg.Transport.Port)

	if err := srv.Serve(ln); err != nil {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
			return fmt.Errorf("client: socks5 serve: %w", err)
		}
	}
	return nil
}

// dialTunnel is called by the socks5 library for every CONNECT request.
// It establishes an encrypted tunnel to the server, forwards the destination
// address, waits for the server ACK, and returns a FrameConnAdapter.
func (c *Client) dialTunnel(ctx context.Context, _, addr string) (net.Conn, error) {
	raw, err := c.transport.Dial(ctx)
	if err != nil {
		return nil, fmt.Errorf("dial tunnel: %w", err)
	}

	res, err := c.hs.Initiate(raw)
	if err != nil {
		raw.Close()
		return nil, fmt.Errorf("handshake: %w", err)
	}

	fc, err := NewFrameConn(raw, res, c.cfg, c.pad, c.tim)
	if err != nil {
		raw.Close()
		return nil, fmt.Errorf("frame conn: %w", err)
	}

	// Send destination address: [2-byte big-endian length][host:port]
	destBytes := []byte(addr)
	hdr := [2]byte{byte(len(destBytes) >> 8), byte(len(destBytes))}
	if err := fc.WriteMsg(append(hdr[:], destBytes...)); err != nil {
		fc.Close()
		return nil, fmt.Errorf("send dest: %w", err)
	}

	// Wait for server ACK (0x00 = connected, anything else = error).
	ack, err := fc.ReadMsg()
	if err != nil {
		fc.Close()
		return nil, fmt.Errorf("server ack: %w", err)
	}
	if len(ack) == 0 || ack[0] != 0x00 {
		fc.Close()
		return nil, fmt.Errorf("server ack: target unreachable (code 0x%02x)", ack[0])
	}

	log.Printf("[client] → %s", addr)
	return NewFrameConnAdapter(fc), nil
}
