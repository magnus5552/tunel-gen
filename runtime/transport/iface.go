// Package transport provides network transport implementations for tunnel-gen.
package transport

import (
	"context"
	"net"
)

// Transport abstracts the network layer used to carry the tunnel.
type Transport interface {
	// Dial connects to the remote server and returns a raw net.Conn.
	Dial(ctx context.Context) (net.Conn, error)

	// Listen starts listening for incoming connections.
	Listen() (net.Listener, error)
}
