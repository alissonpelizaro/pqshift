// Package scanner defines the engine interface and the helpers engines use to
// turn observations into findings.
package scanner

import (
	"bytes"
	"fmt"
	"os"
	"path"
	"strings"
	"sync"

	"github.com/alissonpelizaro/shorbreak/internal/kb"
	"github.com/alissonpelizaro/shorbreak/internal/model"
)

// File is a candidate file handed to engines. Content is read lazily once.
type File struct {
	Path string // relative to the scan root, slash-separated
	Abs  string
	Size int64

	once sync.Once
	data []byte
	err  error
}

// Base returns the lowercase file name.
func (f *File) Base() string { return strings.ToLower(path.Base(f.Path)) }

// Ext returns the lowercase extension including the dot.
func (f *File) Ext() string { return strings.ToLower(path.Ext(f.Path)) }

// Content reads the file once.
func (f *File) Content() ([]byte, error) {
	f.once.Do(func() { f.data, f.err = os.ReadFile(f.Abs) })
	return f.data, f.err
}

// IsText reports whether the content looks like text (no NUL in the first 8KB).
func (f *File) IsText() bool {
	b, err := f.Content()
	if err != nil {
		return false
	}
	if len(b) > 8192 {
		b = b[:8192]
	}
	return !bytes.Contains(b, []byte{0})
}

// Lines returns the content split into lines.
func (f *File) Lines() []string {
	b, err := f.Content()
	if err != nil {
		return nil
	}
	return strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n")
}

// Emitter receives findings from engines.
type Emitter func(model.Finding)

// Engine discovers cryptographic assets in files.
type Engine interface {
	Name() string
	Wants(f *File) bool
	Scan(f *File, emit Emitter) error
}

// New builds a finding from a normalized algorithm match.
func New(m *kb.Match, engine, ruleID string, loc model.Location) model.Finding {
	b := kb.Default()
	al := m.Algorithm
	fn := m.Function
	// Resolve usage-dependent entries.
	if al.Name == "EC" {
		switch fn {
		case "sign", "verify":
			al = b.ByName("ECDSA")
		case "key-agree", "derive":
			al = b.ByName("ECDH")
		}
	}
	f := model.Finding{
		RuleID:     ruleID,
		Engine:     engine,
		AssetType:  model.AssetAlgorithm,
		Algorithm:  al.Name,
		Family:     al.Family,
		Primitive:  al.Primitive,
		KeySize:    m.KeySize,
		Curve:      m.Curve,
		Function:   fn,
		Status:     al.Status,
		OID:        al.OID,
		Confidence: "high",
		Location:   loc,
	}
	if m.Hash != "" {
		f.Parameter = m.Hash
	}
	if al.Family == "RSA" || al.Family == "DSA" || al.Family == "ECC" {
		switch fn {
		case "sign", "verify":
			f.Primitive = model.PrimitiveSignature
		case "encrypt", "decrypt", "wrap":
			f.Primitive = model.PrimitivePKE
		}
	}
	if f.Curve == "" {
		f.Curve = al.Curve
	}
	if f.Function == "" && f.Primitive == model.PrimitiveHash {
		// A bare hash reference (EVP_md5(), MessageDigest "MD5") is a digest.
		f.Function = "digest"
	}
	f.Title = DefaultTitle(&f)
	return f
}

// FromName normalizes name and builds a finding; it returns false when the
// name is not a known algorithm.
func FromName(name, fn, engine, ruleID string, loc model.Location) (model.Finding, bool) {
	m := kb.Default().Normalize(name)
	if m == nil {
		return model.Finding{}, false
	}
	if fn != "" {
		m.Function = fn
	}
	return New(m, engine, ruleID, loc), true
}

var functionLabels = map[string]string{
	"keygen": "key generation", "sign": "signature", "verify": "signature verification",
	"encrypt": "encryption", "decrypt": "decryption", "key-agree": "key agreement",
	"encapsulate": "key encapsulation", "decapsulate": "key decapsulation", "digest": "hashing",
	"tag": "MAC", "derive": "key derivation", "use": "usage", "wrap": "key wrapping",
	"config": "configuration", "key": "key material", "certificate": "certificate",
}

// DefaultTitle renders a short description such as "RSA-2048 key generation".
func DefaultTitle(f *model.Finding) string {
	label := functionLabels[f.Function]
	if label == "" {
		switch f.Primitive {
		case model.PrimitiveSignature:
			label = "signature"
		case model.PrimitiveKeyAgree:
			label = "key agreement"
		case model.PrimitiveKEM:
			label = "key encapsulation"
		case model.PrimitiveHash:
			label = "hash"
		case model.PrimitivePKE:
			label = "public-key operation"
		default:
			label = "usage"
		}
	}
	return fmt.Sprintf("%s %s", f.Display(), label)
}

// Snippet trims a source line for display.
func Snippet(line string) string {
	s := strings.TrimSpace(line)
	if len(s) > 160 {
		s = s[:157] + "..."
	}
	return s
}
