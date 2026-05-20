// Command tunnel-server starts the tunnel-gen server side.
//
// Usage:
//
//	tunnel-server -config path/to/config.yaml [-loglevel debug]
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
	flag.Parse()

	cfg, err := dsl.LoadConfig(*configPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}

	srv, err := tunnel.NewServer(cfg)
	if err != nil {
		log.Fatalf("server init: %v", err)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	if err := srv.Run(ctx); err != nil && err != context.Canceled {
		log.Fatalf("server: %v", err)
	}
	log.Println("server: shutdown")
}
