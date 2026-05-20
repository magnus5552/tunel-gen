package transport

import (
	"context"
	"fmt"
	"net"

	"tunnel-gen/dsl"
)

// RawTCP is a plain TCP transport without any TLS.
type RawTCP struct {
	cfg *dsl.TransportConf
}

// NewRawTCP creates a raw-TCP transport from a DSL config.
func NewRawTCP(cfg *dsl.TransportConf) *RawTCP {
	return &RawTCP{cfg: cfg}
}

func (t *RawTCP) Dial(ctx context.Context) (net.Conn, error) {
	addr := fmt.Sprintf("%s:%d", t.cfg.Host, t.cfg.Port)
	d := &net.Dialer{}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("raw-tcp dial %s: %w", addr, err)
	}
	return conn, nil
}

func (t *RawTCP) Listen() (net.Listener, error) {
	host := t.cfg.Host
	if host == "" {
		host = "0.0.0.0"
	}
	addr := fmt.Sprintf("%s:%d", host, t.cfg.Port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("raw-tcp listen %s: %w", addr, err)
	}
	return ln, nil
}
