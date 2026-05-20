// Command tunnel-client starts the tunnel-gen client side.
// It exposes a local SOCKS5 proxy that forwards traffic through the encrypted tunnel.
//
// Usage:
//
//	tunnel-client -config path/to/config.yaml [-socks5 127.0.0.1:1080]
//
// Test with:
//
//	curl --socks5 127.0.0.1:1080 http://example.com
package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"

	"tunnel-gen/dsl"
	"tunnel-gen/runtime/tunnel"
)

func main() {
	configPath := flag.String("config", "config.yaml", "path to DSL config file")
	socks5Addr := flag.String("socks5", "127.0.0.1:1080", "local SOCKS5 listen address")
	flag.Parse()

	cfg, err := dsl.LoadConfig(*configPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}

	client, err := tunnel.NewClient(cfg, *socks5Addr)
	if err != nil {
		log.Fatalf("client init: %v", err)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	if err := client.Run(ctx); err != nil && err != context.Canceled {
		log.Fatalf("client: %v", err)
	}
	log.Println("client: shutdown")
}
