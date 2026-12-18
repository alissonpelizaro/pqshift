package probe

import (
	"context"
	"crypto/tls"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func server(t *testing.T, cfg *tls.Config) string {
	t.Helper()
	s := httptest.NewUnstartedServer(http.NotFoundHandler())
	s.TLS = cfg
	s.Config.ErrorLog = log.New(io.Discard, "", 0) // probe handshakes fail on purpose
	s.StartTLS()
	t.Cleanup(s.Close)
	return strings.TrimPrefix(s.URL, "https://")
}

func algorithms(t *testing.T, addr string) map[string]bool {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	fs, err := TLS(ctx, addr, Options{Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, f := range fs {
		got[f.Algorithm] = true
	}
	return got
}

func TestTLSDetectsHybridDefault(t *testing.T) {
	got := algorithms(t, server(t, &tls.Config{}))
	if !got["X25519MLKEM768"] {
		t.Errorf("Go's default server negotiates X25519MLKEM768, probe saw %v", got)
	}
}

func TestTLSDetectsClassicalOnly(t *testing.T) {
	got := algorithms(t, server(t, &tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP256}}))
	if got["X25519MLKEM768"] || got["SecP256r1MLKEM768"] {
		t.Errorf("classical-only server reported as hybrid: %v", got)
	}
	if !got["ECDH"] {
		t.Errorf("P-256 key exchange not reported: %v", got)
	}
	if !got["ECDSA"] && !got["RSA"] {
		t.Errorf("server certificate not inventoried: %v", got)
	}
}

func TestSSHBannerAndKex(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.Write([]byte("SSH-2.0-OpenSSH_9.9\r\n"))
		c.Write(kexinit([]string{"mlkem768x25519-sha256", "curve25519-sha256"}, []string{"ssh-ed25519", "rsa-sha2-512"}))
		time.Sleep(200 * time.Millisecond)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	fs, err := SSH(ctx, ln.Addr().String(), Options{Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	var kx []string
	for _, f := range fs {
		got[f.Algorithm] = true
		if f.Protocol != nil && len(f.Protocol.KeyExchanges) > 0 {
			kx = f.Protocol.KeyExchanges
		}
	}
	// One key-exchange finding per endpoint names the best group; the full
	// offer, classical fallback included, travels in Protocol.KeyExchanges.
	for _, want := range []string{"X25519MLKEM768", "Ed25519", "RSA"} {
		if !got[want] {
			t.Errorf("SSH probe missed %s, got %v", want, got)
		}
	}
	if strings.Join(kx, ",") != "mlkem768x25519-sha256,curve25519-sha256" {
		t.Errorf("key exchange offer = %v", kx)
	}
}

// kexinit builds an unencrypted SSH_MSG_KEXINIT packet (RFC 4253 §7.1).
func kexinit(kex, hostkey []string) []byte {
	nameList := func(xs []string) []byte {
		s := strings.Join(xs, ",")
		return append([]byte{byte(len(s) >> 24), byte(len(s) >> 16), byte(len(s) >> 8), byte(len(s))}, s...)
	}
	payload := []byte{20}
	payload = append(payload, make([]byte, 16)...)
	payload = append(payload, nameList(kex)...)
	payload = append(payload, nameList(hostkey)...)
	for i := 0; i < 8; i++ {
		payload = append(payload, nameList([]string{"aes256-gcm@openssh.com"})...)
	}
	payload = append(payload, 0, 0, 0, 0, 0)
	pad := 8 - (len(payload)+5)%8
	if pad < 4 {
		pad += 8
	}
	n := len(payload) + pad + 1
	pkt := []byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n), byte(pad)}
	pkt = append(pkt, payload...)
	return append(pkt, make([]byte, pad)...)
}
