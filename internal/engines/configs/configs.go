// Package configs inventories key exchange, signature and protocol settings
// in server, VPN and infrastructure-as-code configuration files.
package configs

import (
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/alissonpelizaro/shorbreak/internal/kb"
	"github.com/alissonpelizaro/shorbreak/internal/model"
	"github.com/alissonpelizaro/shorbreak/internal/scanner"
)

// Kind identifies a configuration format.
type Kind string

const (
	Nginx      Kind = "nginx"
	Apache     Kind = "apache"
	HAProxy    Kind = "haproxy"
	SSHD       Kind = "openssh"
	OpenVPN    Kind = "openvpn"
	StrongSwan Kind = "strongswan"
	WireGuard  Kind = "wireguard"
	Terraform  Kind = "terraform"
	K8s        Kind = "kubernetes"
	Proxy      Kind = "proxy"
)

// Engine scans configuration files.
type Engine struct{}

func New() *Engine { return &Engine{} }

func (e *Engine) Name() string { return "configs" }

func (e *Engine) Wants(f *scanner.File) bool {
	return f.Size < 2<<20 && Detect(f) != ""
}

// Detect classifies a file by name and, for generic extensions, content.
func Detect(f *scanner.File) Kind {
	base, ext := f.Base(), f.Ext()
	dir := strings.ToLower(path.Dir(f.Path))
	switch {
	case base == "sshd_config" || base == "ssh_config" || strings.HasSuffix(dir, "sshd_config.d") || strings.HasSuffix(dir, "ssh_config.d"):
		return SSHD
	case base == "haproxy.cfg" || (ext == ".cfg" && strings.Contains(dir, "haproxy")):
		return HAProxy
	case base == "ipsec.conf" || base == "swanctl.conf" || strings.Contains(dir, "swanctl"):
		return StrongSwan
	case ext == ".ovpn":
		return OpenVPN
	case ext == ".tf":
		return Terraform
	}
	if !f.IsText() {
		return ""
	}
	content := ""
	if b, err := f.Content(); err == nil {
		content = string(b)
	}
	switch ext {
	case ".conf", ".vhost", ".site", "":
		switch {
		case strings.Contains(content, "[Interface]") && strings.Contains(content, "PrivateKey"):
			return WireGuard
		case strings.Contains(content, "ssl_certificate") || strings.Contains(content, "ssl_protocols") || strings.Contains(content, "ssl_ecdh_curve"):
			return Nginx
		case strings.Contains(content, "SSLEngine") || strings.Contains(content, "SSLProtocol") || strings.Contains(content, "SSLOpenSSLConfCmd"):
			return Apache
		case strings.Contains(content, "tls-version-min") || strings.Contains(content, "ecdh-curve") ||
			(strings.Contains(content, "\nremote ") && strings.Contains(content, "dev tun")) || strings.Contains(content, "tls-groups"):
			return OpenVPN
		case strings.Contains(content, "KexAlgorithms") || strings.Contains(content, "HostKeyAlgorithms"):
			return SSHD
		}
	case ".yaml", ".yml", ".toml", ".json":
		switch {
		case strings.Contains(content, "cert-manager.io") && strings.Contains(content, "privateKey"):
			return K8s
		case strings.Contains(content, "ecdh_curves") || strings.Contains(content, "curvePreferences") || strings.Contains(content, "CurvePreferences"):
			return Proxy
		}
	}
	return ""
}

func (e *Engine) Scan(f *scanner.File, emit scanner.Emitter) error {
	kind := Detect(f)
	lines := f.Lines()
	c := &ctx{f: f, lines: lines, emit: emit, kind: kind}
	switch kind {
	case Nginx:
		c.nginx()
	case Apache:
		c.apache()
	case HAProxy:
		c.haproxy()
	case SSHD:
		c.sshd()
	case OpenVPN:
		c.openvpn()
	case StrongSwan:
		c.strongswan()
	case WireGuard:
		c.wireguard()
	case Terraform:
		c.terraform()
	case K8s:
		c.certManager()
	case Proxy:
		c.proxy()
	}
	return nil
}

type ctx struct {
	f     *scanner.File
	lines []string
	emit  scanner.Emitter
	kind  Kind
}

func (c *ctx) loc(line int) model.Location {
	s := ""
	if line > 0 && line <= len(c.lines) {
		s = scanner.Snippet(c.lines[line-1])
	}
	return model.Location{Path: c.f.Path, Line: line, Snippet: s}
}

func (c *ctx) rule(name string) string { return "config." + string(c.kind) + "." + name }

// directive returns lines (1-based) whose first token equals name
// (case-insensitive), with the remaining value and trailing ";" removed.
func (c *ctx) directive(name string) []struct {
	line  int
	value string
} {
	var out []struct {
		line  int
		value string
	}
	for i, raw := range c.lines {
		l := strings.TrimSpace(raw)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if j := strings.Index(l, " #"); j > 0 {
			l = strings.TrimSpace(l[:j])
		}
		fields := strings.Fields(l)
		if len(fields) == 0 || !strings.EqualFold(fields[0], name) {
			continue
		}
		v := strings.TrimSpace(strings.TrimPrefix(l, fields[0]))
		v = strings.TrimPrefix(v, "=")
		v = strings.TrimSpace(strings.TrimSuffix(v, ";"))
		out = append(out, struct {
			line  int
			value string
		}{i + 1, strings.Trim(v, `"`)})
	}
	return out
}

// groups emits one finding per key-exchange group of a configured list and
// marks classical entries as fallbacks when a hybrid is present.
func (c *ctx) groups(line int, items []string, protocol, rule string) {
	var fs []model.Finding
	hasPQ := false
	for _, it := range items {
		it = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(it, "+"), "^"))
		if it == "" || strings.EqualFold(it, "auto") || strings.EqualFold(it, "default") {
			continue
		}
		it = strings.TrimPrefix(strings.TrimPrefix(it, "Curve"), "curve_")
		m := kb.Default().Normalize(it)
		if m == nil {
			continue
		}
		if m.Algorithm.Name == "EC" {
			m = kb.Default().Normalize("ECDH " + m.Raw)
		}
		m.Function = "key-agree"
		fd := scanner.New(m, "configs/"+string(c.kind), rule, c.loc(line))
		fd.Protocol = &model.ProtocolInfo{Name: protocol}
		fd.AddTag(protocol)
		if fd.IsQuantumSafe() {
			hasPQ = true
		}
		fs = append(fs, fd)
	}
	for _, fd := range fs {
		if hasPQ && !fd.IsQuantumSafe() && fd.Primitive.IsKeyEstablishment() {
			fd.AddTag("classical-fallback")
		}
		c.emit(fd)
	}
}

// signatures emits findings for a signature algorithm list (SSH host keys).
func (c *ctx) signatures(line int, items []string, protocol, rule string) {
	for _, it := range items {
		it = strings.TrimSpace(strings.TrimLeft(it, "+-^"))
		if it == "" || strings.Contains(it, "*") {
			continue
		}
		m := kb.Default().Normalize(it)
		if m == nil {
			continue
		}
		m.Function = "sign"
		fd := scanner.New(m, "configs/"+string(c.kind), rule, c.loc(line))
		fd.Parameter = it
		fd.Protocol = &model.ProtocolInfo{Name: protocol}
		if it == "ssh-rsa" || strings.HasPrefix(it, "ssh-rsa-cert") {
			fd.AddTag("weak-signature-hash")
			fd.Message = "ssh-rsa signs with SHA-1; prefer rsa-sha2-512 while migrating to post-quantum signatures."
		}
		fd.Title = it + " signature"
		c.emit(fd)
	}
}

// protocolVersion emits a classically broken protocol version.
func (c *ctx) protocolVersion(line int, version, rule string) {
	fd := model.Finding{
		RuleID: rule, Engine: "configs/" + string(c.kind), AssetType: model.AssetProtocol,
		Algorithm: version, Family: "TLS", Primitive: model.PrimitiveOther, Function: "config",
		Status: model.StatusBroken, Confidence: "high", Location: c.loc(line),
		Title:    version + " enabled",
		Protocol: &model.ProtocolInfo{Name: "tls", Version: version},
		Message:  version + " is deprecated (RFC 8996) and lacks modern key exchange.",
	}
	c.emit(fd)
}

// libraryDefault records a TLS endpoint that relies on the TLS library's
// default groups, whose post-quantum support depends on the version.
func (c *ctx) libraryDefault(line int, lib, rule, note string) {
	fd := model.Finding{
		RuleID: rule, Engine: "configs/" + string(c.kind), AssetType: model.AssetProtocol,
		Algorithm: "TLS key exchange (library default)", Family: "TLS", Primitive: model.PrimitiveKeyAgree,
		Function: "config", Status: model.StatusUnknown, Confidence: "medium", Location: c.loc(line),
		Title:    "TLS key exchange left to " + lib + " defaults",
		Message:  note,
		Protocol: &model.ProtocolInfo{Name: "tls"},
	}
	fd.AddTag("library-default")
	c.emit(fd)
}

var weakCipherToken = regexp.MustCompile(`(?i)^(rc4|des|3des|des-cbc3|idea|seed|md5|null|export|exp|bf)`)

func (c *ctx) cipherList(line int, value, sep, rule string) {
	for _, tok := range strings.Split(value, sep) {
		tok = strings.TrimSpace(tok)
		if tok == "" || strings.HasPrefix(tok, "!") || strings.HasPrefix(tok, "-") {
			continue
		}
		tok = strings.TrimPrefix(tok, "+")
		if !weakCipherToken.MatchString(tok) {
			continue
		}
		if m := kb.Default().Normalize(tok); m != nil && m.Algorithm.Status == model.StatusBroken {
			m.Function = "encrypt"
			fd := scanner.New(m, "configs/"+string(c.kind), rule, c.loc(line))
			fd.Parameter = tok
			fd.Title = tok + " cipher enabled"
			c.emit(fd)
		}
	}
}

func split(v string, seps string) []string {
	return strings.FieldsFunc(v, func(r rune) bool { return strings.ContainsRune(seps, r) })
}

// ------------------------------------------------------------- nginx

func (c *ctx) nginx() {
	curves := c.directive("ssl_ecdh_curve")
	for _, d := range curves {
		c.groups(d.line, split(d.value, ":"), "tls", c.rule("ssl-ecdh-curve"))
	}
	for _, d := range c.directive("ssl_protocols") {
		for _, p := range strings.Fields(d.value) {
			if p == "SSLv3" || p == "TLSv1" || p == "TLSv1.1" || p == "SSLv2" {
				c.protocolVersion(d.line, strings.Replace(p, "TLSv", "TLS ", 1), c.rule("ssl-protocols"))
			}
		}
	}
	for _, d := range c.directive("ssl_ciphers") {
		c.cipherList(d.line, d.value, ":", c.rule("ssl-ciphers"))
	}
	if len(curves) == 0 {
		if certs := c.directive("ssl_certificate"); len(certs) > 0 {
			c.libraryDefault(certs[0].line, "OpenSSL", c.rule("default-groups"),
				"No ssl_ecdh_curve is set, so nginx uses the OpenSSL defaults: OpenSSL 3.5+ offers X25519MLKEM768, older versions negotiate classical X25519 or P-256.")
		}
	}
}

// ------------------------------------------------------------ apache

func (c *ctx) apache() {
	found := false
	for _, d := range c.directive("SSLOpenSSLConfCmd") {
		fields := strings.Fields(d.value)
		if len(fields) >= 2 && (strings.EqualFold(fields[0], "Curves") || strings.EqualFold(fields[0], "Groups")) {
			found = true
			c.groups(d.line, split(fields[1], ":"), "tls", c.rule("groups"))
		}
	}
	for _, d := range c.directive("SSLProtocol") {
		for _, p := range strings.Fields(d.value) {
			if strings.HasPrefix(p, "-") {
				continue
			}
			p = strings.TrimPrefix(p, "+")
			if p == "SSLv3" || p == "TLSv1" || p == "TLSv1.1" {
				c.protocolVersion(d.line, strings.Replace(p, "TLSv", "TLS ", 1), c.rule("ssl-protocol"))
			}
		}
	}
	for _, d := range c.directive("SSLCipherSuite") {
		c.cipherList(d.line, d.value, ":", c.rule("cipher-suite"))
	}
	if !found {
		if eng := c.directive("SSLEngine"); len(eng) > 0 {
			c.libraryDefault(eng[0].line, "OpenSSL", c.rule("default-groups"),
				"No SSLOpenSSLConfCmd Groups is set, so Apache uses the OpenSSL defaults: OpenSSL 3.5+ offers X25519MLKEM768, older versions do not.")
		}
	}
}

// ----------------------------------------------------------- haproxy

func (c *ctx) haproxy() {
	for _, name := range []string{"ssl-default-bind-curves", "ssl-default-server-curves"} {
		for _, d := range c.directive(name) {
			c.groups(d.line, split(d.value, ":"), "tls", c.rule("curves"))
		}
	}
	reBindCurves := regexp.MustCompile(`\bcurves\s+(\S+)`)
	reMinVer := regexp.MustCompile(`ssl-min-ver\s+(SSLv3|TLSv1\.0|TLSv1\.1)`)
	for i, l := range c.lines {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "#") {
			continue
		}
		if strings.HasPrefix(t, "bind ") || strings.HasPrefix(t, "server ") {
			if m := reBindCurves.FindStringSubmatch(t); m != nil {
				c.groups(i+1, split(m[1], ":"), "tls", c.rule("bind-curves"))
			}
		}
		if m := reMinVer.FindStringSubmatch(t); m != nil {
			c.protocolVersion(i+1, strings.Replace(strings.Replace(m[1], "TLSv", "TLS ", 1), ".0", "", 1), c.rule("ssl-min-ver"))
		}
	}
	for _, d := range c.directive("ssl-default-bind-ciphers") {
		c.cipherList(d.line, d.value, ":", c.rule("ciphers"))
	}
}

// ----------------------------------------------------------- openssh

var hybridSSH = []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"}

func (c *ctx) sshd() {
	kex := c.directive("KexAlgorithms")
	for _, d := range kex {
		v := d.value
		switch {
		case strings.HasPrefix(v, "-"):
			for _, h := range hybridSSH {
				if strings.Contains(v, h) {
					fd, _ := scanner.FromName(h, "key-agree", "configs/openssh", c.rule("kex-removes-hybrid"), c.loc(d.line))
					fd.Status = model.StatusVulnerable
					fd.Title = "KexAlgorithms removes the post-quantum hybrid " + h
					fd.AddTag("disables-pq-default")
					c.emit(fd)
				}
			}
		case strings.HasPrefix(v, "+"), strings.HasPrefix(v, "^"):
			// Appends or prepends to the OpenSSH defaults, which include a hybrid since 9.0.
			c.groups(d.line, append(split(v[1:], ","), "sntrup761x25519-sha512"), "ssh", c.rule("kex"))
		default:
			c.groups(d.line, split(v, ","), "ssh", c.rule("kex"))
		}
	}
	for _, name := range []string{"HostKeyAlgorithms", "PubkeyAcceptedAlgorithms", "PubkeyAcceptedKeyTypes", "CASignatureAlgorithms"} {
		for _, d := range c.directive(name) {
			if strings.HasPrefix(d.value, "-") {
				continue
			}
			c.signatures(d.line, split(d.value, ","), "ssh", c.rule(strings.ToLower(name)))
		}
	}
	for _, d := range c.directive("HostKey") {
		base := strings.ToLower(path.Base(d.value))
		alg := ""
		for _, a := range []string{"ed25519", "ecdsa", "rsa", "dsa"} {
			if strings.Contains(base, a) {
				alg = a
				break
			}
		}
		if alg == "" {
			continue
		}
		if fd, ok := scanner.FromName(alg, "sign", "configs/openssh", c.rule("hostkey"), c.loc(d.line)); ok {
			fd.Title = "SSH host key " + d.value + " (" + fd.Display() + ")"
			fd.Protocol = &model.ProtocolInfo{Name: "ssh"}
			c.emit(fd)
		}
	}
	for _, d := range c.directive("Ciphers") {
		c.cipherList(d.line, strings.ReplaceAll(d.value, "arcfour", "rc4"), ",", c.rule("ciphers"))
	}
	if len(kex) == 0 && strings.Contains(c.f.Base(), "sshd_config") {
		fd := model.Finding{
			RuleID: c.rule("default-kex"), Engine: "configs/openssh", AssetType: model.AssetProtocol,
			Algorithm: "SSH key exchange (OpenSSH default)", Family: "SSH", Primitive: model.PrimitiveKeyAgree,
			Function: "config", Status: model.StatusUnknown, Confidence: "medium", Location: c.loc(1),
			Title:    "SSH key exchange left to OpenSSH defaults",
			Message:  "OpenSSH 9.0+ prefers sntrup761x25519-sha512 and 10.0+ prefers mlkem768x25519-sha256 by default; older servers negotiate classical curve25519 or ECDH.",
			Protocol: &model.ProtocolInfo{Name: "ssh"},
		}
		fd.AddTag("library-default")
		c.emit(fd)
	}
}

// ----------------------------------------------------------- openvpn

func (c *ctx) openvpn() {
	for _, d := range c.directive("ecdh-curve") {
		c.groups(d.line, []string{d.value}, "tls", c.rule("ecdh-curve"))
	}
	for _, d := range c.directive("tls-groups") {
		c.groups(d.line, split(d.value, ":"), "tls", c.rule("tls-groups"))
	}
	for _, d := range c.directive("dh") {
		if strings.EqualFold(d.value, "none") {
			continue
		}
		if fd, ok := scanner.FromName("DH", "key-agree", "configs/openvpn", c.rule("dh"), c.loc(d.line)); ok {
			if m := regexp.MustCompile(`(\d{4})`).FindStringSubmatch(d.value); m != nil {
				fd.KeySize, _ = strconv.Atoi(m[1])
				fd.Title = scanner.DefaultTitle(&fd)
			}
			c.emit(fd)
		}
	}
	for _, d := range c.directive("tls-version-min") {
		if strings.HasPrefix(d.value, "1.0") || strings.HasPrefix(d.value, "1.1") {
			c.protocolVersion(d.line, "TLS "+strings.Fields(d.value)[0], c.rule("tls-version-min"))
		}
	}
	for _, name := range []string{"cipher", "data-ciphers", "ncp-ciphers"} {
		for _, d := range c.directive(name) {
			c.cipherList(d.line, d.value, ":", c.rule("cipher"))
		}
	}
}

// -------------------------------------------------------- strongswan

var reProposal = regexp.MustCompile(`(?i)^\s*(ike|esp|proposals)\s*=\s*(.+)$`)

func (c *ctx) strongswan() {
	for i, l := range c.lines {
		m := reProposal.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		for _, prop := range split(m[2], ",") {
			prop = strings.TrimSuffix(strings.TrimSpace(prop), "!")
			var items []string
			for _, tok := range strings.Split(prop, "-") {
				tok = strings.ToLower(strings.TrimSpace(tok))
				for _, pfx := range []string{"ke1_", "ke2_", "ke3_", "ke4_", "ke5_", "ke6_", "ke7_"} {
					tok = strings.TrimPrefix(tok, pfx)
				}
				if strings.HasPrefix(tok, "modp") || strings.HasPrefix(tok, "ecp") || strings.HasPrefix(tok, "curve") ||
					strings.HasPrefix(tok, "x25519") || strings.HasPrefix(tok, "x448") || strings.HasPrefix(tok, "mlkem") ||
					strings.HasPrefix(tok, "brainpool") {
					items = append(items, tok)
				}
			}
			c.groups(i+1, items, "ipsec", c.rule("proposal"))
		}
	}
}

// --------------------------------------------------------- wireguard

func (c *ctx) wireguard() {
	psk := false
	for _, l := range c.lines {
		if strings.HasPrefix(strings.TrimSpace(l), "PresharedKey") {
			psk = true
		}
	}
	for _, d := range c.directive("PrivateKey") {
		fd, ok := scanner.FromName("X25519", "key-agree", "configs/wireguard", c.rule("interface"), c.loc(d.line))
		if !ok {
			continue
		}
		fd.Location.Snippet = "PrivateKey = <redacted>"
		fd.Title = "WireGuard interface (Curve25519 key exchange)"
		fd.Protocol = &model.ProtocolInfo{Name: "wireguard"}
		if psk {
			fd.AddTag("psk-mitigated")
			fd.Message = "A PresharedKey adds a symmetric layer that protects recorded traffic against a future quantum computer if it was distributed out of band."
		} else {
			fd.Message = "WireGuard's Noise handshake uses X25519. Without a PresharedKey, recorded traffic is exposed to harvest-now-decrypt-later."
			fd.Remediation = "Add a PresharedKey per peer, distributed out of band, until a post-quantum WireGuard handshake is available."
		}
		c.emit(fd)
	}
}

// --------------------------------------------------------- terraform

var (
	reTFAlg      = regexp.MustCompile(`^\s*algorithm\s*=\s*"(RSA|ECDSA|ED25519)"`)
	reTFRSABits  = regexp.MustCompile(`^\s*rsa_bits\s*=\s*(\d+)`)
	reTFCurve    = regexp.MustCompile(`^\s*ecdsa_curve\s*=\s*"(\w+)"`)
	reTFKMSSpec  = regexp.MustCompile(`^\s*(?:customer_master_key_spec|key_spec)\s*=\s*"((?:RSA|ECC|ML_DSA|SM2)_?\w*)"`)
	reTFGCPAlg   = regexp.MustCompile(`^\s*algorithm\s*=\s*"((?:RSA|EC|PQ)_[A-Z0-9_]+)"`)
	reTFAzure    = regexp.MustCompile(`^\s*key_type\s*=\s*"(RSA|RSA-HSM|EC|EC-HSM)"`)
	reTFAzSize   = regexp.MustCompile(`^\s*key_size\s*=\s*(\d+)`)
	reTFAzCurve  = regexp.MustCompile(`^\s*curve\s*=\s*"([\w-]+)"`)
	reTFACM      = regexp.MustCompile(`^\s*key_algorithm\s*=\s*"((?:RSA|EC)_\w+)"`)
	reTFSSLPol   = regexp.MustCompile(`^\s*ssl_policy\s*=\s*"([^"]+)"`)
	reTFResource = regexp.MustCompile(`^\s*resource\s+"([\w-]+)"`)
)

func (c *ctx) terraform() {
	resource := ""
	for i, l := range c.lines {
		if m := reTFResource.FindStringSubmatch(l); m != nil {
			resource = m[1]
		}
		line := i + 1
		emitName := func(name, fn, rule string, adjust func(*model.Finding)) {
			fd, ok := scanner.FromName(name, fn, "configs/terraform", c.rule(rule), c.loc(line))
			if !ok {
				return
			}
			if adjust != nil {
				adjust(&fd)
			}
			fd.Title = scanner.DefaultTitle(&fd) + " (" + resource + ")"
			fd.AddTag("iac")
			c.emit(fd)
		}
		switch {
		case resource == "tls_private_key" && reTFAlg.MatchString(l):
			alg := reTFAlg.FindStringSubmatch(l)[1]
			emitName(alg, "keygen", "tls-private-key", func(f *model.Finding) {
				win := c.window(i, 6)
				if m := reTFRSABits.FindStringSubmatch(win); m != nil {
					f.KeySize, _ = strconv.Atoi(m[1])
				} else if alg == "RSA" {
					f.KeySize = 2048 // provider default
				}
				if m := reTFCurve.FindStringSubmatch(win); m != nil {
					f.Curve = kb.CanonicalCurve(m[1])
				} else if alg == "ECDSA" {
					f.Curve = "P-224" // provider default
				}
			})
		case reTFKMSSpec.MatchString(l):
			emitName(reTFKMSSpec.FindStringSubmatch(l)[1], "", "kms-key-spec", nil)
		case strings.HasPrefix(resource, "google_kms") && reTFGCPAlg.MatchString(l):
			emitName(reTFGCPAlg.FindStringSubmatch(l)[1], "", "gcp-kms-algorithm", nil)
		case strings.HasPrefix(resource, "azurerm_key_vault_key") && reTFAzure.MatchString(l):
			t := strings.TrimSuffix(reTFAzure.FindStringSubmatch(l)[1], "-HSM")
			emitName(t, "", "azure-key-type", func(f *model.Finding) {
				win := c.window(i, 6)
				if m := reTFAzSize.FindStringSubmatch(win); m != nil {
					f.KeySize, _ = strconv.Atoi(m[1])
				}
				if m := reTFAzCurve.FindStringSubmatch(win); m != nil {
					f.Curve = kb.CanonicalCurve(m[1])
				}
			})
		case reTFACM.MatchString(l):
			v := reTFACM.FindStringSubmatch(l)[1]
			emitName(strings.TrimPrefix(v, "EC_"), "sign", "acm-key-algorithm", nil)
		case reTFSSLPol.MatchString(l):
			pol := reTFSSLPol.FindStringSubmatch(l)[1]
			name := "ECDH"
			if strings.Contains(strings.ToUpper(pol), "PQ") {
				name = "X25519MLKEM768"
			}
			emitName(name, "key-agree", "lb-ssl-policy", func(f *model.Finding) {
				f.Parameter = pol
				f.Confidence = "medium"
				f.Protocol = &model.ProtocolInfo{Name: "tls"}
			})
		}
	}
}

func (c *ctx) window(i, n int) string {
	end := i + n
	if end > len(c.lines) {
		end = len(c.lines)
	}
	return strings.Join(c.lines[i:end], "\n")
}

// ------------------------------------------------------ cert-manager

var (
	reCMAlg  = regexp.MustCompile(`^\s*algorithm:\s*["']?(RSA|ECDSA|Ed25519)["']?`)
	reCMSize = regexp.MustCompile(`^\s*size:\s*(\d+)`)
)

func (c *ctx) certManager() {
	for i, l := range c.lines {
		m := reCMAlg.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		fd, ok := scanner.FromName(m[1], "sign", "configs/kubernetes", c.rule("cert-manager-private-key"), c.loc(i+1))
		if !ok {
			continue
		}
		win := c.window(i-3+boolInt(i < 3)*3, 8)
		if s := reCMSize.FindStringSubmatch(win); s != nil {
			n, _ := strconv.Atoi(s[1])
			switch fd.Algorithm {
			case "RSA":
				fd.KeySize = n
			case "ECDSA":
				fd.Curve = map[int]string{256: "P-256", 384: "P-384", 521: "P-521"}[n]
			}
		} else if fd.Algorithm == "RSA" {
			fd.KeySize = 2048
		} else if fd.Algorithm == "ECDSA" {
			fd.Curve = "P-256"
		}
		fd.Title = "cert-manager certificate key " + fd.Display()
		fd.AddTag("iac")
		c.emit(fd)
	}
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// --------------------------------------------- envoy, traefik, caddy

var reInlineCurves = regexp.MustCompile(`(?i)(ecdh_curves|curvePreferences)["']?\s*[:=]\s*\[([^\]]+)\]`)

func (c *ctx) proxy() {
	for i, l := range c.lines {
		if m := reInlineCurves.FindStringSubmatch(l); m != nil {
			var items []string
			for _, it := range split(m[2], ",") {
				items = append(items, strings.Trim(strings.TrimSpace(it), `"'`))
			}
			c.groups(i+1, items, "tls", c.rule("curves"))
		}
	}
}
