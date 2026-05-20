// Command keygen generates Curve25519 keypairs for use in Noise-based protocols.
//
// Usage:
//
//	keygen [-suite 25519:ChaChaPoly:BLAKE2s]
//
// Output:
//
//	private_key: <64 hex chars>  ← put in noise.local_key
//	public_key:  <64 hex chars>  ← share with the other side as noise.remote_key
package main

import (
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"log"

	"github.com/flynn/noise"
)

func main() {
	suite := flag.String("suite", "25519:ChaChaPoly:BLAKE2s", "cipher suite")
	flag.Parse()

	cs, err := parseSuite(*suite)
	if err != nil {
		log.Fatalf("keygen: %v", err)
	}

	kp, err := cs.GenerateKeypair(rand.Reader)
	if err != nil {
		log.Fatalf("keygen: generate keypair: %v", err)
	}

	fmt.Printf("private_key: %s\n", hex.EncodeToString(kp.Private))
	fmt.Printf("public_key:  %s\n", hex.EncodeToString(kp.Public))
}

func parseSuite(s string) (noise.CipherSuite, error) {
	switch s {
	case "25519:ChaChaPoly:BLAKE2s":
		return noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashBLAKE2s), nil
	case "25519:ChaChaPoly:SHA256":
		return noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashSHA256), nil
	case "25519:AESGCM:SHA256":
		return noise.NewCipherSuite(noise.DH25519, noise.CipherAESGCM, noise.HashSHA256), nil
	default:
		return nil, fmt.Errorf("unknown suite %q", s)
	}
}
