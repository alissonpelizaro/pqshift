// Package kb holds Shorbreak's knowledge base: the algorithm catalog used to
// normalize the many spellings of cryptographic algorithms, and the library
// catalog that records post-quantum support per dependency and runtime.
package kb

import (
	_ "embed"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"

	"github.com/alissonpelizaro/shorbreak/internal/model"
)

//go:embed data/algorithms.yaml
var algorithmsYAML []byte

//go:embed data/libraries.yaml
var librariesYAML []byte

// Algorithm is one catalog entry.
type Algorithm struct {
	Name          string              `yaml:"name" json:"name"`
	Family        string              `yaml:"family" json:"family"`
	Primitive     model.Primitive     `yaml:"primitive" json:"primitive"`
	Status        model.QuantumStatus `yaml:"status" json:"status"`
	QuantumLevel  int                 `yaml:"quantumLevel" json:"nistQuantumLevel,omitempty"`
	ClassicalBits int                 `yaml:"classicalBits" json:"classicalBits,omitempty"`
	Curve         string              `yaml:"curve" json:"curve,omitempty"`
	OID           string              `yaml:"oid" json:"oid,omitempty"`
	Patterns      []string            `yaml:"patterns" json:"patterns"`
	Description   string              `yaml:"description" json:"description"`
	Replacement   string              `yaml:"replacement" json:"replacement"`

	compiled []*regexp.Regexp
}

// Library is one dependency or runtime entry.
type Library struct {
	Ecosystem  string   `yaml:"ecosystem" json:"ecosystem,omitempty"`
	Name       string   `yaml:"name" json:"name"`
	Classical  []string `yaml:"classical" json:"classical,omitempty"`
	PQC        string   `yaml:"pqc" json:"pqc"`
	PQCSince   string   `yaml:"pqcSince" json:"pqcSince,omitempty"`
	Confidence string   `yaml:"confidence" json:"confidence"`
	Note       string   `yaml:"note" json:"note,omitempty"`
	Source     string   `yaml:"source" json:"source,omitempty"`
}

// Base is the loaded knowledge base.
type Base struct {
	Algorithms []*Algorithm
	Libraries  []*Library
	Runtimes   []*Library
	byName     map[string]*Algorithm
	libIndex   map[string]*Library
}

var (
	once    sync.Once
	loaded  *Base
	loadErr error
)

// Default returns the embedded knowledge base. It panics if the embedded
// YAML is invalid, which is caught by unit tests.
func Default() *Base {
	once.Do(func() { loaded, loadErr = Load(algorithmsYAML, librariesYAML) })
	if loadErr != nil {
		panic(loadErr)
	}
	return loaded
}

// Load parses catalog documents.
func Load(algos, libs []byte) (*Base, error) {
	var a struct {
		Algorithms []*Algorithm `yaml:"algorithms"`
	}
	if err := yaml.Unmarshal(algos, &a); err != nil {
		return nil, fmt.Errorf("algorithms catalog: %w", err)
	}
	var l struct {
		Libraries []*Library `yaml:"libraries"`
		Runtimes  []*Library `yaml:"runtimes"`
	}
	if err := yaml.Unmarshal(libs, &l); err != nil {
		return nil, fmt.Errorf("libraries catalog: %w", err)
	}
	b := &Base{Algorithms: a.Algorithms, Libraries: l.Libraries, Runtimes: l.Runtimes,
		byName: map[string]*Algorithm{}, libIndex: map[string]*Library{}}
	for _, al := range b.Algorithms {
		for _, p := range al.Patterns {
			re, err := regexp.Compile("(?i)" + p)
			if err != nil {
				return nil, fmt.Errorf("algorithm %s: pattern %q: %w", al.Name, p, err)
			}
			al.compiled = append(al.compiled, re)
		}
		b.byName[strings.ToLower(al.Name)] = al
	}
	for _, lib := range b.Libraries {
		b.libIndex[lib.Ecosystem+"|"+strings.ToLower(lib.Name)] = lib
	}
	return b, nil
}

// ByName returns the catalog entry with the canonical name.
func (b *Base) ByName(name string) *Algorithm { return b.byName[strings.ToLower(name)] }

// Library looks a dependency up by ecosystem and name. Go module paths match
// on prefix so that major-version suffixes (/v5) resolve.
func (b *Base) Library(ecosystem, name string) *Library {
	name = strings.ToLower(name)
	if l, ok := b.libIndex[ecosystem+"|"+name]; ok {
		return l
	}
	if ecosystem == "go" {
		for _, l := range b.Libraries {
			if l.Ecosystem == "go" && strings.HasPrefix(name, strings.ToLower(l.Name)+"/") {
				return l
			}
		}
	}
	return nil
}

// Runtime returns the runtime entry by name.
func (b *Base) Runtime(name string) *Library {
	for _, r := range b.Runtimes {
		if r.Name == name {
			return r
		}
	}
	return nil
}

// Match is the result of normalizing an algorithm identifier.
type Match struct {
	Algorithm *Algorithm
	Raw       string
	KeySize   int
	Curve     string
	Hash      string
	Mode      string
	Function  string
}

// Name returns the canonical algorithm name.
func (m *Match) Name() string { return m.Algorithm.Name }

var (
	reWith     = regexp.MustCompile(`(?i)^(md5|sha-?1|sha-?224|sha-?256|sha-?384|sha-?512|sha3-?\d+)with(rsa|ecdsa|dsa|rsaandmgf1|rsa/pss|plain-ecdsa)`)
	reDigits   = regexp.MustCompile(`(\d{3,5})`)
	reSigWords = regexp.MustCompile(`(?i)(with|sign|sig|^rs\d|^ps\d|^es\d|pss|dsa|ssh-|rsa-sha2|^rsa_sign|ec_sign)`)
	reEncWords = regexp.MustCompile(`(?i)(oaep|pkcs1padding|/ecb/|/none/|encrypt|rsa1_5|rsaes|rsa-oaep)`)
)

// Normalize maps an identifier such as "SHA256withRSA", "RSA/ECB/OAEPPadding",
// "secp384r1", "ecdh-sha2-nistp256" or "ML-KEM-768" to a catalog entry.
func (b *Base) Normalize(raw string) *Match {
	s := strings.TrimSpace(strings.Trim(raw, `"'`+"`"))
	if s == "" {
		return nil
	}
	lower := strings.ToLower(s)
	for _, al := range b.Algorithms {
		for _, re := range al.compiled {
			if re.MatchString(lower) {
				m := &Match{Algorithm: al, Raw: s}
				m.enrich(lower)
				return m
			}
		}
	}
	return nil
}

func (m *Match) enrich(lower string) {
	if w := reWith.FindStringSubmatch(lower); w != nil {
		m.Hash = canonicalHash(w[1])
		m.Function = "sign"
	}
	fam := m.Algorithm.Family
	switch fam {
	case "RSA", "DH":
		if d := reDigits.FindStringSubmatch(lower); d != nil {
			// Hash sizes (256, 384, 512) are below 1024 and are ignored.
			if n, _ := strconv.Atoi(d[1]); n >= 1024 && n <= 16384 {
				m.KeySize = n
			}
		}
		if strings.HasPrefix(lower, "modp") || strings.Contains(lower, "group") {
			m.KeySize = modpSize(lower)
		}
		if strings.HasPrefix(lower, "ffdhe") {
			m.KeySize, _ = strconv.Atoi(strings.TrimPrefix(lower, "ffdhe"))
		}
	case "ECC", "ECDSA", "ECDH":
		if c := CanonicalCurve(lower); c != "" {
			m.Curve = c
		}
	}
	if m.Algorithm.Curve != "" && m.Curve == "" {
		m.Curve = m.Algorithm.Curve
	}
	if m.Function == "" {
		switch {
		case reEncWords.MatchString(lower):
			m.Function = "encrypt"
		case reSigWords.MatchString(lower):
			m.Function = "sign"
		}
	}
	if strings.Contains(lower, "/") {
		parts := strings.Split(lower, "/")
		if len(parts) >= 2 {
			m.Mode = parts[1]
		}
	}
}

func canonicalHash(h string) string {
	h = strings.ReplaceAll(strings.ToUpper(h), "-", "")
	if strings.HasPrefix(h, "SHA3") {
		return "SHA3-" + strings.TrimPrefix(h, "SHA3")
	}
	if strings.HasPrefix(h, "SHA") {
		return "SHA-" + strings.TrimPrefix(h, "SHA")
	}
	return h
}

// modpSize maps IKE/SSH group names to modulus sizes.
func modpSize(s string) int {
	if strings.Contains(s, "exchange") {
		return 0 // negotiated group size
	}
	groups := map[string]int{"group1": 768, "group2": 1024, "group5": 1536, "group14": 2048,
		"group15": 3072, "group16": 4096, "group17": 6144, "group18": 8192}
	for k, v := range groups {
		if strings.Contains(s, k+"-") || strings.HasSuffix(s, k) || strings.Contains(s, k+"_") {
			return v
		}
	}
	if d := reDigits.FindStringSubmatch(s); d != nil {
		if n, _ := strconv.Atoi(d[1]); n >= 768 {
			return n
		}
	}
	return 0
}

var curveAliases = []struct {
	re    *regexp.Regexp
	curve string
}{
	{regexp.MustCompile(`(?i)(p-?224|secp224r1|nistp224|nist224p)`), "P-224"},
	{regexp.MustCompile(`(?i)(p-?256|secp256r1|prime256v1|nistp256|nist256p|ecp256|es256|ecc_nist_p256|x9_62_prime256v1)`), "P-256"},
	{regexp.MustCompile(`(?i)(p-?384|secp384r1|nistp384|nist384p|ecp384|es384|ecc_nist_p384)`), "P-384"},
	{regexp.MustCompile(`(?i)(p-?521|secp521r1|nistp521|nist521p|ecp521|es512|ecc_nist_p521)`), "P-521"},
	{regexp.MustCompile(`(?i)(secp256k1|es256k|p256k1)`), "secp256k1"},
	{regexp.MustCompile(`(?i)brainpoolp(\d+)`), "brainpool"},
	{regexp.MustCompile(`(?i)(x25519|curve25519|ed25519)`), "Curve25519"},
	{regexp.MustCompile(`(?i)(x448|curve448|ed448)`), "Curve448"},
}

// CanonicalCurve maps curve spellings (secp256r1, prime256v1, NID_X9_62_prime256v1,
// nistp256, P256) to NIST names.
func CanonicalCurve(s string) string {
	for _, c := range curveAliases {
		if m := c.re.FindStringSubmatch(s); m != nil {
			if c.curve == "brainpool" {
				return "brainpoolP" + m[1] + "r1"
			}
			return c.curve
		}
	}
	return ""
}

// ClassicalBits estimates classical security strength (NIST SP 800-57).
func ClassicalBits(family string, keySize int, curve string) int {
	switch family {
	case "RSA", "DH", "DSA", "ElGamal":
		switch {
		case keySize == 0:
			return 0
		case keySize < 2048:
			return 80
		case keySize < 3072:
			return 112
		case keySize < 7680:
			return 128
		case keySize < 15360:
			return 192
		default:
			return 256
		}
	case "ECC", "ECDSA", "ECDH", "EdDSA":
		switch curve {
		case "P-224":
			return 112
		case "P-256", "secp256k1", "Curve25519", "brainpoolP256r1":
			return 128
		case "P-384", "brainpoolP384r1":
			return 192
		case "Curve448":
			return 224
		case "P-521", "brainpoolP512r1":
			return 256
		}
	}
	return 0
}

// SortedAlgorithms returns catalog entries sorted by status then name, for
// documentation output.
func (b *Base) SortedAlgorithms() []*Algorithm {
	out := append([]*Algorithm(nil), b.Algorithms...)
	rank := map[model.QuantumStatus]int{model.StatusBroken: 0, model.StatusVulnerable: 1,
		model.StatusWeakened: 2, model.StatusHybrid: 3, model.StatusSafe: 4}
	sort.SliceStable(out, func(i, j int) bool {
		if rank[out[i].Status] != rank[out[j].Status] {
			return rank[out[i].Status] < rank[out[j].Status]
		}
		return out[i].Name < out[j].Name
	})
	return out
}
