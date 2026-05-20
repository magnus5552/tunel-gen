package handshake

import (
	"net"
	"testing"

	"tunnel-gen/dsl"
)

func TestNoiseHandshake(t *testing.T) {
	const suite = "25519:ChaChaPoly:BLAKE2s"

	tests := []struct {
		name           string
		pattern        string
		localKey       string
		psk            string
		needsRemoteKey bool
	}{
		{name: "NN", pattern: "NN"},
		{name: "XX", pattern: "XX", localKey: "generate"},
		{name: "NNpsk0", pattern: "NNpsk0",
			psk: "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"},
		{name: "XXpsk3", pattern: "XXpsk3", localKey: "generate",
			psk: "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"},
		{name: "IKpsk2", pattern: "IKpsk2", localKey: "generate", needsRemoteKey: true,
			psk: "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			serverH, err := NewNoise(&dsl.NoiseConf{
				Pattern:     tc.pattern,
				CipherSuite: suite,
				LocalKey:    tc.localKey,
				PSK:         tc.psk,
			})
			if err != nil {
				t.Fatal("NewNoise server:", err)
			}

			clientCfg := &dsl.NoiseConf{
				Pattern:     tc.pattern,
				CipherSuite: suite,
				LocalKey:    tc.localKey,
				PSK:         tc.psk,
			}
			if tc.needsRemoteKey {
				clientCfg.RemoteKey = serverH.LocalPublicKey()
			}

			runHandshakeRoundtrip(t, serverH, clientCfg)
		})
	}
}

// runHandshakeRoundtrip performs a full handshake over an in-process TCP
// connection and verifies a message encrypted by the initiator can be
// decrypted by the responder.
func runHandshakeRoundtrip(t *testing.T, serverH *NoiseHandshaker, clientCfg *dsl.NoiseConf) {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal("listen:", err)
	}
	defer ln.Close()

	type result struct {
		res *Result
		err error
	}
	srvCh := make(chan result, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			srvCh <- result{nil, err}
			return
		}
		defer conn.Close()
		res, err := serverH.Respond(conn)
		srvCh <- result{res, err}
	}()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal("dial:", err)
	}
	defer conn.Close()

	clientH, err := NewNoise(clientCfg)
	if err != nil {
		t.Fatal("NewNoise client:", err)
	}
	clientRes, err := clientH.Initiate(conn)
	if err != nil {
		t.Fatal("Initiate:", err)
	}

	srv := <-srvCh
	if srv.err != nil {
		t.Fatal("Respond:", srv.err)
	}

	const msg = "hello tunnel-gen"
	ct, err := clientRes.NoiseSend.Encrypt(nil, nil, []byte(msg))
	if err != nil {
		t.Fatal("encrypt:", err)
	}
	got, err := srv.res.NoiseRecv.Decrypt(nil, nil, ct)
	if err != nil {
		t.Fatal("decrypt:", err)
	}
	if string(got) != msg {
		t.Errorf("roundtrip mismatch: got %q, want %q", got, msg)
	}
}
