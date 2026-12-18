// Package golang inventories cryptography in Go source using the go/ast
// syntax tree, so import aliases, composite literals and arguments are
// resolved precisely instead of matched with patterns.
package golang

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"

	"github.com/alissonpelizaro/shorbreak/internal/kb"
	"github.com/alissonpelizaro/shorbreak/internal/model"
	"github.com/alissonpelizaro/shorbreak/internal/scanner"
)

type sym struct {
	alg      string
	fn       string
	sizeArg  int // index of the key-size argument, -1 when absent
	curveArg int // index of an elliptic.PXXX() argument, -1 when absent
}

func s(alg, fn string) sym { return sym{alg: alg, fn: fn, sizeArg: -1, curveArg: -1} }

// symbols maps import paths to the functions and identifiers that reveal an
// algorithm. Selectors are matched on calls and on bare references.
var symbols = map[string]map[string]sym{
	"crypto/rsa": {
		"GenerateKey":               {alg: "RSA", fn: "keygen", sizeArg: 1, curveArg: -1},
		"GenerateMultiPrimeKey":     {alg: "RSA", fn: "keygen", sizeArg: 2, curveArg: -1},
		"EncryptOAEP":               s("RSA", "encrypt"),
		"EncryptPKCS1v15":           s("RSA", "encrypt"),
		"DecryptOAEP":               s("RSA", "decrypt"),
		"DecryptPKCS1v15":           s("RSA", "decrypt"),
		"DecryptPKCS1v15SessionKey": s("RSA", "decrypt"),
		"SignPKCS1v15":              s("RSA", "sign"),
		"SignPSS":                   s("RSA", "sign"),
		"VerifyPKCS1v15":            s("RSA", "verify"),
		"VerifyPSS":                 s("RSA", "verify"),
	},
	"crypto/ecdsa": {
		"GenerateKey": {alg: "ECDSA", fn: "keygen", sizeArg: -1, curveArg: 0},
		"Sign":        s("ECDSA", "sign"),
		"SignASN1":    s("ECDSA", "sign"),
		"Verify":      s("ECDSA", "verify"),
		"VerifyASN1":  s("ECDSA", "verify"),
	},
	"crypto/ecdh": {
		"P256":   s("ECDH P-256", "key-agree"),
		"P384":   s("ECDH P-384", "key-agree"),
		"P521":   s("ECDH P-521", "key-agree"),
		"X25519": s("X25519", "key-agree"),
	},
	"crypto/elliptic": {
		"P224": s("P-224", ""), "P256": s("P-256", ""), "P384": s("P-384", ""), "P521": s("P-521", ""),
		"GenerateKey": s("EC", "keygen"),
	},
	"crypto/ed25519": {
		"GenerateKey": s("Ed25519", "keygen"), "NewKeyFromSeed": s("Ed25519", "keygen"),
		"Sign": s("Ed25519", "sign"), "Verify": s("Ed25519", "verify"),
	},
	"crypto/dsa": {
		"GenerateKey": s("DSA", "keygen"), "GenerateParameters": s("DSA", "keygen"),
		"Sign": s("DSA", "sign"), "Verify": s("DSA", "verify"),
	},
	"crypto/des":  {"NewCipher": s("DES", "encrypt"), "NewTripleDESCipher": s("3DES", "encrypt")},
	"crypto/rc4":  {"NewCipher": s("RC4", "encrypt")},
	"crypto/md5":  {"New": s("MD5", "digest"), "Sum": s("MD5", "digest")},
	"crypto/sha1": {"New": s("SHA-1", "digest"), "Sum": s("SHA-1", "digest")},
	"crypto/mlkem": {
		"GenerateKey768": s("ML-KEM-768", "keygen"), "NewDecapsulationKey768": s("ML-KEM-768", "keygen"),
		"NewEncapsulationKey768": s("ML-KEM-768", "encapsulate"),
		"GenerateKey1024":        s("ML-KEM-1024", "keygen"), "NewDecapsulationKey1024": s("ML-KEM-1024", "keygen"),
		"NewEncapsulationKey1024": s("ML-KEM-1024", "encapsulate"),
	},
	"crypto/mldsa": {
		"MLDSA44": s("ML-DSA-44", "sign"), "MLDSA65": s("ML-DSA-65", "sign"), "MLDSA87": s("ML-DSA-87", "sign"),
	},
	"crypto/hpke": {
		"MLKEM768X25519": s("X25519MLKEM768", "encapsulate"), "MLKEM768P256": s("SecP256r1MLKEM768", "encapsulate"),
		"MLKEM1024P384": s("SecP384r1MLKEM1024", "encapsulate"), "MLKEM768": s("ML-KEM-768", "encapsulate"),
		"MLKEM1024": s("ML-KEM-1024", "encapsulate"), "DHKEM": s("ECDH", "encapsulate"),
	},
	"golang.org/x/crypto/curve25519": {
		"X25519": s("X25519", "key-agree"), "ScalarMult": s("X25519", "key-agree"), "ScalarBaseMult": s("X25519", "key-agree"),
	},
	"golang.org/x/crypto/nacl/box": {
		"GenerateKey": s("X25519", "keygen"), "Seal": s("X25519", "encrypt"), "SealAnonymous": s("X25519", "encrypt"),
	},
	"golang.org/x/crypto/ed25519": {
		"GenerateKey": s("Ed25519", "keygen"), "Sign": s("Ed25519", "sign"),
	},
	"golang.org/x/crypto/md4": {"New": s("MD4", "digest")},

	// Quantum-safe primitives are inventoried too: a CBOM lists every asset.
	"crypto/aes":    {"NewCipher": s("AES", "encrypt")},
	"crypto/sha256": {"New": s("SHA-256", "digest"), "Sum256": s("SHA-256", "digest"), "New224": s("SHA-224", "digest"), "Sum224": s("SHA-224", "digest")},
	"crypto/sha512": {"New": s("SHA-512", "digest"), "Sum512": s("SHA-512", "digest"), "New384": s("SHA-384", "digest"), "Sum384": s("SHA-384", "digest")},
	"crypto/sha3": {
		"New256": s("SHA-3", "digest"), "New384": s("SHA-3", "digest"), "New512": s("SHA-3", "digest"),
		"Sum256": s("SHA-3", "digest"), "Sum384": s("SHA-3", "digest"), "Sum512": s("SHA-3", "digest"),
	},
	"crypto/hmac":                          {"New": s("HMAC", "tag")},
	"crypto/pbkdf2":                        {"Key": s("PBKDF2", "derive")},
	"golang.org/x/crypto/pbkdf2":           {"Key": s("PBKDF2", "derive")},
	"golang.org/x/crypto/chacha20poly1305": {"New": s("ChaCha20-Poly1305", "encrypt"), "NewX": s("ChaCha20-Poly1305", "encrypt")},
}

// jwtPackages hold SigningMethodXXX identifiers.
var jwtPackages = []string{"github.com/golang-jwt/jwt", "github.com/dgrijalva/jwt-go"}

// pqImports are import paths that by themselves prove post-quantum usage.
var pqImports = map[string]string{
	"github.com/cloudflare/circl/kem/mlkem":   "ML-KEM",
	"github.com/cloudflare/circl/sign/mldsa":  "ML-DSA",
	"github.com/cloudflare/circl/kem/hybrid":  "X25519MLKEM768",
	"github.com/cloudflare/circl/sign/slhdsa": "SLH-DSA",
	"github.com/open-quantum-safe/liboqs-go":  "ML-KEM",
}

var tlsGroups = map[string]string{
	"CurveP256": "ECDH P-256", "CurveP384": "ECDH P-384", "CurveP521": "ECDH P-521", "X25519": "X25519",
	"X25519MLKEM768": "X25519MLKEM768", "SecP256r1MLKEM768": "SecP256r1MLKEM768",
	"SecP384r1MLKEM1024": "SecP384r1MLKEM1024", "MLKEM1024": "ML-KEM-1024",
}

var weakTLSVersions = map[string]string{"VersionSSL30": "SSL 3.0", "VersionTLS10": "TLS 1.0", "VersionTLS11": "TLS 1.1"}

// Engine scans .go files.
type Engine struct{}

func New() *Engine { return &Engine{} }

func (e *Engine) Name() string { return "source/go" }

func (e *Engine) Wants(f *scanner.File) bool { return f.Ext() == ".go" }

func (e *Engine) Scan(f *scanner.File, emit scanner.Emitter) error {
	src, err := f.Content()
	if err != nil {
		return err
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, f.Path, src, parser.SkipObjectResolution)
	if err != nil {
		return nil // not valid Go (templates, partial files): skip silently
	}
	v := &visitor{fset: fset, path: f.Path, lines: f.Lines(), emit: emit, imports: map[string]string{},
		consumed: map[ast.Node]bool{}, seen: map[string]bool{}, usedPkgs: map[string]bool{}}
	for _, imp := range file.Imports {
		p, _ := strconv.Unquote(imp.Path.Value)
		name := p[strings.LastIndex(p, "/")+1:]
		if strings.HasPrefix(name, "v") && isDigits(name[1:]) { // module major version suffix
			trim := strings.TrimSuffix(p, "/"+name)
			name = trim[strings.LastIndex(trim, "/")+1:]
		}
		if imp.Name != nil {
			name = imp.Name.Name
		}
		v.imports[name] = p
		for prefix, alg := range pqImports {
			if p == prefix || strings.HasPrefix(p, prefix+"/") {
				v.report(imp, alg, "use", "go.import.pq", "medium")
			}
		}
	}
	ast.Inspect(file, v.visit)
	return nil
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

type visitor struct {
	fset     *token.FileSet
	path     string
	lines    []string
	emit     scanner.Emitter
	imports  map[string]string
	consumed map[ast.Node]bool
	seen     map[string]bool
	usedPkgs map[string]bool
}

func (v *visitor) pkgOf(sel *ast.SelectorExpr) (string, bool) {
	id, ok := sel.X.(*ast.Ident)
	if !ok {
		return "", false
	}
	p, ok := v.imports[id.Name]
	return p, ok
}

func (v *visitor) visit(n ast.Node) bool {
	switch x := n.(type) {
	case *ast.CaseClause:
		// `case tls.CurveP256:` inspects a value, it does not configure one.
		for _, e := range x.List {
			v.consumeSelectors(e)
		}
	case *ast.BinaryExpr:
		if x.Op == token.EQL || x.Op == token.NEQ {
			v.consumeSelectors(x.X)
			v.consumeSelectors(x.Y)
		}
	case *ast.CompositeLit:
		v.tlsConfig(x)
	case *ast.CallExpr:
		if sel, ok := x.Fun.(*ast.SelectorExpr); ok {
			if p, ok := v.pkgOf(sel); ok {
				if sy, ok := symbols[p][sel.Sel.Name]; ok {
					v.call(x, sel, sy)
				}
			}
		}
	case *ast.SelectorExpr:
		if v.consumed[x] {
			return true
		}
		p, ok := v.pkgOf(x)
		if !ok {
			return true
		}
		if sy, ok := symbols[p][x.Sel.Name]; ok {
			v.consumed[x] = true
			v.report(x, sy.alg, sy.fn, ruleID(p, x.Sel.Name), "high")
			return true
		}
		for _, jp := range jwtPackages {
			if strings.HasPrefix(p, jp) && strings.HasPrefix(x.Sel.Name, "SigningMethod") {
				name := strings.TrimPrefix(x.Sel.Name, "SigningMethod")
				if name != "HS256" && name != "HS384" && name != "HS512" && name != "HMAC" && name != "None" {
					v.report(x, name, "sign", "go.jwt.signing-method", "high")
				}
			}
		}
		if p == "crypto/tls" {
			if ver, ok := weakTLSVersions[x.Sel.Name]; ok {
				v.reportProtocol(x, ver)
			}
			if g, ok := tlsGroups[x.Sel.Name]; ok {
				v.report(x, g, "key-agree", "go.crypto.tls.curve-id", "medium")
			}
		}
	}
	return true
}

func ruleID(pkg, name string) string {
	return "go." + strings.ReplaceAll(strings.TrimPrefix(pkg, "golang.org/x/"), "/", ".") + "." + strings.ToLower(name)
}

func (v *visitor) call(c *ast.CallExpr, sel *ast.SelectorExpr, sy sym) {
	v.consumed[sel] = true
	m := kb.Default().Normalize(sy.alg)
	if m == nil {
		return
	}
	m.Function = sy.fn
	if sy.sizeArg >= 0 && sy.sizeArg < len(c.Args) {
		if lit, ok := c.Args[sy.sizeArg].(*ast.BasicLit); ok && lit.Kind == token.INT {
			m.KeySize, _ = strconv.Atoi(lit.Value)
		}
	}
	if sy.curveArg >= 0 && sy.curveArg < len(c.Args) {
		if inner, ok := c.Args[sy.curveArg].(*ast.CallExpr); ok {
			if isel, ok := inner.Fun.(*ast.SelectorExpr); ok {
				m.Curve = kb.CanonicalCurve(isel.Sel.Name)
				v.consumed[isel] = true
			}
		}
	}
	if sy.alg == "ECDH" && len(c.Args) > 0 { // hpke.DHKEM(ecdh.X25519())
		if inner, ok := c.Args[0].(*ast.CallExpr); ok {
			if isel, ok := inner.Fun.(*ast.SelectorExpr); ok {
				v.consumed[isel] = true
				if isel.Sel.Name == "X25519" {
					m = kb.Default().Normalize("X25519")
					m.Function = "encapsulate"
				} else {
					m.Curve = kb.CanonicalCurve(isel.Sel.Name)
				}
			}
		}
	}
	p, _ := v.pkgOf(sel)
	v.emitMatch(c, m, ruleID(p, sel.Sel.Name), "high")
}

func (v *visitor) report(n ast.Node, alg, fn, rule, confidence string) {
	m := kb.Default().Normalize(alg)
	if m == nil {
		return
	}
	if fn != "" {
		m.Function = fn
	}
	v.emitMatch(n, m, rule, confidence)
}

func (v *visitor) emitMatch(n ast.Node, m *kb.Match, rule, confidence string) {
	pos := v.fset.Position(n.Pos())
	key := strconv.Itoa(pos.Line) + "|" + m.Algorithm.Name
	if v.seen[key] {
		return
	}
	v.seen[key] = true
	f := scanner.New(m, "source/go", rule, v.loc(pos))
	f.Confidence = confidence
	v.emit(f)
}

func (v *visitor) loc(pos token.Position) model.Location {
	snippet := ""
	if pos.Line-1 < len(v.lines) && pos.Line > 0 {
		snippet = scanner.Snippet(v.lines[pos.Line-1])
	}
	return model.Location{Path: v.path, Line: pos.Line, Column: pos.Column, Snippet: snippet}
}

// tlsConfig inspects tls.Config{...} literals: CurvePreferences decides
// whether the post-quantum hybrid default of Go 1.24+ stays enabled.
func (v *visitor) tlsConfig(cl *ast.CompositeLit) {
	sel, ok := cl.Type.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Config" {
		return
	}
	if p, ok := v.pkgOf(sel); !ok || p != "crypto/tls" {
		return
	}
	for _, el := range cl.Elts {
		kv, ok := el.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		key, ok := kv.Key.(*ast.Ident)
		if !ok || key.Name != "CurvePreferences" {
			continue
		}
		list, ok := kv.Value.(*ast.CompositeLit)
		if !ok {
			continue
		}
		var groups []string
		hasPQ := false
		for _, g := range list.Elts {
			gs, ok := g.(*ast.SelectorExpr)
			if !ok {
				continue
			}
			v.consumed[gs] = true
			if name, ok := tlsGroups[gs.Sel.Name]; ok {
				groups = append(groups, name)
				if strings.Contains(name, "MLKEM") || strings.Contains(name, "ML-KEM") {
					hasPQ = true
				}
			}
		}
		pos := v.fset.Position(kv.Pos())
		for _, g := range groups {
			m := kb.Default().Normalize(g)
			if m == nil {
				continue
			}
			m.Function = "key-agree"
			f := scanner.New(m, "source/go", "go.crypto.tls.curve-preferences", v.loc(pos))
			if !f.IsQuantumSafe() && hasPQ {
				f.AddTag("classical-fallback")
			}
			if !hasPQ {
				f.AddTag("disables-pq-default")
				f.Message = "tls.Config.CurvePreferences lists only classical groups, which disables the X25519MLKEM768 hybrid that Go 1.24+ enables by default."
			}
			key := strconv.Itoa(pos.Line) + "|" + f.Algorithm
			if !v.seen[key] {
				v.seen[key] = true
				v.emit(f)
			}
		}
	}
}

func (v *visitor) reportProtocol(n ast.Node, version string) {
	pos := v.fset.Position(n.Pos())
	key := strconv.Itoa(pos.Line) + "|" + version
	if v.seen[key] {
		return
	}
	v.seen[key] = true
	f := model.Finding{
		RuleID: "go.crypto.tls.legacy-version", Engine: "source/go", AssetType: model.AssetProtocol,
		Algorithm: version, Family: "TLS", Primitive: model.PrimitiveOther, Function: "config",
		Status: model.StatusBroken, Confidence: "medium", Location: v.loc(pos),
		Title:    version + " allowed",
		Protocol: &model.ProtocolInfo{Name: "tls", Version: version},
	}
	v.emit(f)
}

// consumeSelectors marks package selectors in a comparison so they are not
// reported as uses: `if id == tls.CurveP256` reads a value, it configures nothing.
func (v *visitor) consumeSelectors(e ast.Expr) {
	if sel, ok := e.(*ast.SelectorExpr); ok {
		if _, ok := v.pkgOf(sel); ok {
			v.consumed[sel] = true
		}
	}
}
