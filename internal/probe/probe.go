// Package probe inventories the cryptography that live TLS and SSH endpoints
// actually negotiate. It only performs handshakes: no authentication, no
// payloads, no exploitation. Probe only systems you own or may test.
package probe

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/alissonpelizaro/shorbreak/internal/kb"
	"github.com/alissonpelizaro/shorbreak/internal/model"
	"github.com/alissonpelizaro/shorbreak/internal/scanner"
)

// Options for a probe.
type Options struct {
	Timeout    time.Duration
	ServerName string
}

// pqGroups are offered one at a time to learn which hybrids the server accepts.
var pqGroups = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024}

// shorbreak:ignore the probe offers classical groups on purpose, to detect fallback.
var classicalGroups = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}

func groupName(id tls.CurveID) string {
	switch id {
	case tls.CurveP256:
		return "P-256"
	case tls.CurveP384:
		return "P-384"
	case tls.CurveP521:
		return "P-521"
	case tls.MLKEM1024:
		return "ML-KEM-1024"
	}
	return id.String()
}

// NormalizeTarget adds a default port.
func NormalizeTarget(t string, port string) string {
	t = strings.TrimPrefix(strings.TrimPrefix(t, "https://"), "ssh://")
	t = strings.TrimSuffix(t, "/")
	if i := strings.Index(t, "/"); i >= 0 {
		t = t[:i]
	}
	if _, _, err := net.SplitHostPort(t); err != nil {
		return net.JoinHostPort(t, port)
	}
	return t
}

func handshake(ctx context.Context, addr string, cfg *tls.Config, timeout time.Duration) (*tls.ConnectionState, error) {
	d := &net.Dialer{Timeout: timeout}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(timeout))
	c := tls.Client(raw, cfg)
	if err := c.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	st := c.ConnectionState()
	return &st, nil
}

// TLS probes a TLS endpoint and returns findings.
func TLS(ctx context.Context, target string, o Options) ([]model.Finding, error) {
	addr := NormalizeTarget(target, "443")
	host, _, _ := net.SplitHostPort(addr)
	sni := o.ServerName
	if sni == "" && net.ParseIP(host) == nil {
		sni = host
	}
	base := func() *tls.Config {
		// Inventory, not trust validation: certificates are recorded, not verified.
		return &tls.Config{ServerName: sni, InsecureSkipVerify: true, MinVersion: tls.VersionTLS10} // #nosec G402 shorbreak:ignore legacy versions are probed, not used
	}
	st, err := handshake(ctx, addr, base(), o.Timeout)
	if err != nil {
		return nil, fmt.Errorf("tls handshake with %s: %w", addr, err)
	}
	var supported []string
	for _, g := range pqGroups {
		cfg := base()
		cfg.MinVersion = tls.VersionTLS13
		cfg.CurvePreferences = []tls.CurveID{g}
		if _, err := handshake(ctx, addr, cfg, o.Timeout); err == nil {
			supported = append(supported, groupName(g))
		}
	}
	var classical []string
	for _, g := range classicalGroups {
		cfg := base()
		cfg.CurvePreferences = []tls.CurveID{g}
		if _, err := handshake(ctx, addr, cfg, o.Timeout); err == nil {
			classical = append(classical, groupName(g))
		}
	}
	legacy := ""
	// shorbreak:ignore offering TLS 1.0/1.1 is how the probe detects servers that still accept them.
	for _, v := range []uint16{tls.VersionTLS10, tls.VersionTLS11} {
		cfg := base()
		cfg.MaxVersion = v
		if _, err := handshake(ctx, addr, cfg, o.Timeout); err == nil {
			legacy = tls.VersionName(v)
			break
		}
	}

	loc := model.Location{Endpoint: addr}
	negotiated := groupName(st.CurveID)
	proto := &model.ProtocolInfo{
		Name: "tls", Version: tls.VersionName(st.Version), Negotiated: negotiated,
		KeyExchanges: append(append([]string{}, supported...), classical...), PQSupported: supported,
		CipherSuites: []string{tls.CipherSuiteName(st.CipherSuite)}, ClassicalOnly: len(supported) == 0,
	}
	var out []model.Finding
	kx := model.Finding{
		RuleID: "probe.tls.key-exchange", Engine: "probe/tls", AssetType: model.AssetProtocol,
		Family: "TLS", Primitive: model.PrimitiveKeyAgree, Function: "key-agree", Confidence: "high",
		Location: loc, Protocol: proto,
	}
	if len(supported) > 0 {
		m := kb.Default().Normalize(supported[0])
		kx.Algorithm, kx.Status, kx.Primitive = m.Algorithm.Name, m.Algorithm.Status, model.PrimitiveKEM
		kx.Title = fmt.Sprintf("%s accepts %s", addr, strings.Join(supported, ", "))
		kx.Message = fmt.Sprintf("The server negotiates post-quantum hybrid key exchange. Default handshake used %s (%s).", negotiated, proto.Version)
		if len(classical) > 0 {
			kx.Message += " Classical groups remain available as fallback: " + strings.Join(classical, ", ") + "."
		}
	} else {
		m := kb.Default().Normalize(negotiated)
		if m == nil || m.Algorithm.Family == "ECC" {
			// A bare curve name (P-256) in a key-exchange slot means ECDH.
			curve := ""
			if m != nil {
				curve = m.Curve
			}
			m = kb.Default().Normalize("ECDH")
			m.Curve = curve
		}
		kx.Algorithm, kx.Family, kx.Status, kx.Curve = m.Algorithm.Name, m.Algorithm.Family, model.StatusVulnerable, m.Curve
		kx.Title = fmt.Sprintf("%s negotiates classical %s only", addr, negotiated)
		kx.Message = "No post-quantum hybrid group was accepted (tried X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, ML-KEM-1024). Recorded sessions are exposed to harvest-now-decrypt-later."
		kx.Remediation = "Enable X25519MLKEM768 on the TLS terminator (OpenSSL 3.5+, BoringSSL, Go 1.24+, or a provider that supports hybrid key exchange)."
	}
	out = append(out, kx)
	if legacy != "" {
		out = append(out, model.Finding{
			RuleID: "probe.tls.legacy-version", Engine: "probe/tls", AssetType: model.AssetProtocol,
			Algorithm: legacy, Family: "TLS", Primitive: model.PrimitiveOther, Function: "config",
			Status: model.StatusBroken, Confidence: "high", Location: loc,
			Title: fmt.Sprintf("%s still accepts %s", addr, legacy), Protocol: &model.ProtocolInfo{Name: "tls", Version: legacy},
			Message: legacy + " is deprecated (RFC 8996).", Remediation: "Require TLS 1.2 or later; TLS 1.3 is needed for hybrid key exchange.",
		})
	}
	for i, c := range st.PeerCertificates {
		out = append(out, certFinding(addr, c, i))
	}
	return out, nil
}

func certFinding(addr string, c *x509.Certificate, depth int) model.Finding {
	alg, size, curve := c.PublicKeyAlgorithm.String(), 0, ""
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		alg, size = "RSA", k.N.BitLen()
	case *ecdsa.PublicKey:
		alg, curve = "EC", kb.CanonicalCurve(k.Curve.Params().Name)
	case ed25519.PublicKey:
		alg = "Ed25519"
	}
	m := kb.Default().Normalize(alg)
	if m == nil {
		m = kb.Default().Normalize("RSA")
	}
	m.Function = "sign"
	f := scanner.New(m, "probe/tls", "probe.tls.certificate", model.Location{Endpoint: addr})
	f.AssetType = model.AssetCert
	f.KeySize, f.Curve = size, curve
	role := "leaf"
	if depth > 0 {
		role = fmt.Sprintf("chain[%d]", depth)
	}
	f.Certificate = &model.CertInfo{
		Subject: c.Subject.String(), Issuer: c.Issuer.String(),
		NotBefore: c.NotBefore.UTC().Format(time.RFC3339), NotAfter: c.NotAfter.UTC().Format(time.RFC3339),
		SignatureAlgorithm: c.SignatureAlgorithm.String(), PublicKeyAlgorithm: f.Display(), PublicKeySize: size,
		IsCA: c.IsCA, SerialNumber: c.SerialNumber.Text(16),
	}
	cn := c.Subject.CommonName
	if cn == "" {
		cn = c.Subject.String()
	}
	f.Title = fmt.Sprintf("%s certificate %q (%s)", role, cn, f.Display())
	if c.IsCA {
		f.AddTag("ca")
	}
	return f
}

// ---------------------------------------------------------------- SSH

// SSH reads the server's SSH_MSG_KEXINIT and reports key exchange and host
// key algorithms. No authentication is attempted.
func SSH(ctx context.Context, target string, o Options) ([]model.Finding, error) {
	addr := NormalizeTarget(target, "22")
	d := &net.Dialer{Timeout: o.Timeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(o.Timeout))
	r := bufio.NewReader(conn)
	banner := ""
	for i := 0; i < 20; i++ { // servers may send lines before the banner
		line, err := r.ReadString('\n')
		if err != nil {
			return nil, fmt.Errorf("reading SSH banner: %w", err)
		}
		if strings.HasPrefix(line, "SSH-") {
			banner = strings.TrimSpace(line)
			break
		}
	}
	if banner == "" {
		return nil, errors.New("no SSH banner received")
	}
	if _, err := io.WriteString(conn, "SSH-2.0-Shorbreak_probe\r\n"); err != nil {
		return nil, err
	}
	kex, hostKeys, err := readKexInit(r)
	if err != nil {
		return nil, err
	}
	return sshFindings(addr, banner, kex, hostKeys), nil
}

func readKexInit(r *bufio.Reader) (kex, hostKeys []string, err error) {
	var hdr [5]byte
	if _, err = io.ReadFull(r, hdr[:]); err != nil {
		return nil, nil, fmt.Errorf("reading KEXINIT: %w", err)
	}
	pktLen := binary.BigEndian.Uint32(hdr[:4])
	if pktLen < 17 || pktLen > 256*1024 {
		return nil, nil, fmt.Errorf("unexpected SSH packet length %d", pktLen)
	}
	body := make([]byte, pktLen-1)
	if _, err = io.ReadFull(r, body); err != nil {
		return nil, nil, err
	}
	padding := int(hdr[4])
	if padding > len(body) {
		return nil, nil, errors.New("bad SSH padding")
	}
	payload := body[:len(body)-padding]
	if len(payload) < 17 || payload[0] != 20 { // SSH_MSG_KEXINIT
		return nil, nil, errors.New("first SSH packet is not KEXINIT")
	}
	p := payload[17:] // msg type + 16-byte cookie
	readList := func() ([]string, error) {
		if len(p) < 4 {
			return nil, errors.New("truncated name-list")
		}
		n := binary.BigEndian.Uint32(p[:4])
		if int(n) > len(p)-4 {
			return nil, errors.New("truncated name-list")
		}
		s := string(p[4 : 4+n])
		p = p[4+n:]
		if s == "" {
			return nil, nil
		}
		return strings.Split(s, ","), nil
	}
	if kex, err = readList(); err != nil {
		return nil, nil, err
	}
	hostKeys, err = readList()
	return kex, hostKeys, err
}

func isHybridSSH(name string) bool {
	return strings.Contains(name, "mlkem") || strings.Contains(name, "sntrup")
}

func sshFindings(addr, banner string, kex, hostKeys []string) []model.Finding {
	var pq, classical []string
	for _, k := range kex {
		if strings.HasPrefix(k, "ext-info") || strings.HasPrefix(k, "kex-strict") {
			continue
		}
		if isHybridSSH(k) {
			pq = append(pq, k)
		} else {
			classical = append(classical, k)
		}
	}
	loc := model.Location{Endpoint: addr, Snippet: banner}
	proto := &model.ProtocolInfo{Name: "ssh", Version: banner, KeyExchanges: kex, HostKeys: hostKeys, PQSupported: pq, ClassicalOnly: len(pq) == 0}
	f := model.Finding{
		RuleID: "probe.ssh.key-exchange", Engine: "probe/ssh", AssetType: model.AssetProtocol, Family: "SSH",
		Function: "key-agree", Confidence: "high", Location: loc, Protocol: proto,
	}
	if len(pq) > 0 {
		m := kb.Default().Normalize(pq[0])
		f.Algorithm, f.Status, f.Primitive = m.Algorithm.Name, m.Algorithm.Status, model.PrimitiveKEM
		f.Title = fmt.Sprintf("%s offers %s", addr, strings.Join(pq, ", "))
		f.Message = "The server offers post-quantum hybrid SSH key exchange (" + banner + ")."
	} else {
		f.Algorithm, f.Status, f.Primitive = "ECDH", model.StatusVulnerable, model.PrimitiveKeyAgree
		if len(classical) > 0 {
			if m := kb.Default().Normalize(classical[0]); m != nil {
				f.Algorithm, f.Curve = m.Algorithm.Name, m.Curve
			}
		}
		f.Title = fmt.Sprintf("%s offers classical SSH key exchange only", addr)
		f.Message = "No mlkem768x25519-sha256 or sntrup761x25519-sha512 offered (" + banner + ")."
		f.Remediation = "Upgrade to OpenSSH 9.9+ (mlkem768x25519-sha256, default in 10.0) or enable sntrup761x25519-sha512 (9.0+)."
	}
	out := []model.Finding{f}
	for _, hk := range hostKeys {
		m := kb.Default().Normalize(hk)
		if m == nil {
			continue
		}
		m.Function = "sign"
		h := scanner.New(m, "probe/ssh", "probe.ssh.host-key", model.Location{Endpoint: addr})
		h.AssetType = model.AssetProtocol
		h.Protocol = &model.ProtocolInfo{Name: "ssh"}
		h.Parameter = hk
		h.Title = fmt.Sprintf("%s host key algorithm %s", addr, hk)
		if hk == "ssh-rsa" {
			h.AddTag("weak-signature-hash")
		}
		out = append(out, h)
	}
	return out
}
