package report

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/alissonpelizaro/shorbreak/internal/kb"
	"github.com/alissonpelizaro/shorbreak/internal/model"
	"github.com/alissonpelizaro/shorbreak/internal/scan"
)

// CycloneDX 1.6 document types (the subset Shorbreak emits).
type cdxBOM struct {
	Schema       string          `json:"$schema"`
	BOMFormat    string          `json:"bomFormat"`
	SpecVersion  string          `json:"specVersion"`
	SerialNumber string          `json:"serialNumber"`
	Version      int             `json:"version"`
	Metadata     cdxMetadata     `json:"metadata"`
	Components   []*cdxComponent `json:"components"`
	Dependencies []cdxDependency `json:"dependencies,omitempty"`
}

type cdxMetadata struct {
	Timestamp  string        `json:"timestamp"`
	Tools      cdxTools      `json:"tools"`
	Component  *cdxComponent `json:"component,omitempty"`
	Properties []cdxProperty `json:"properties,omitempty"`
}

type cdxTools struct {
	Components []*cdxComponent `json:"components"`
}

type cdxComponent struct {
	Type             string           `json:"type"`
	BOMRef           string           `json:"bom-ref,omitempty"`
	Name             string           `json:"name"`
	Version          string           `json:"version,omitempty"`
	Description      string           `json:"description,omitempty"`
	Publisher        string           `json:"publisher,omitempty"`
	PURL             string           `json:"purl,omitempty"`
	CryptoProperties *cdxCryptoProps  `json:"cryptoProperties,omitempty"`
	Evidence         *cdxEvidence     `json:"evidence,omitempty"`
	Properties       []cdxProperty    `json:"properties,omitempty"`
	ExternalRefs     []cdxExternalRef `json:"externalReferences,omitempty"`
}

type cdxExternalRef struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

type cdxCryptoProps struct {
	AssetType           string               `json:"assetType"`
	AlgorithmProperties *cdxAlgorithmProps   `json:"algorithmProperties,omitempty"`
	CertificateProps    *cdxCertificateProps `json:"certificateProperties,omitempty"`
	MaterialProps       *cdxMaterialProps    `json:"relatedCryptoMaterialProperties,omitempty"`
	ProtocolProps       *cdxProtocolProps    `json:"protocolProperties,omitempty"`
	OID                 string               `json:"oid,omitempty"`
}

type cdxAlgorithmProps struct {
	Primitive              string   `json:"primitive,omitempty"`
	ParameterSetIdentifier string   `json:"parameterSetIdentifier,omitempty"`
	Curve                  string   `json:"curve,omitempty"`
	ExecutionEnvironment   string   `json:"executionEnvironment,omitempty"`
	ImplementationPlatform string   `json:"implementationPlatform,omitempty"`
	Mode                   string   `json:"mode,omitempty"`
	CryptoFunctions        []string `json:"cryptoFunctions,omitempty"`
	ClassicalSecurityLevel *int     `json:"classicalSecurityLevel,omitempty"`
	NISTQuantumLevel       *int     `json:"nistQuantumSecurityLevel,omitempty"`
}

type cdxCertificateProps struct {
	SubjectName         string `json:"subjectName,omitempty"`
	IssuerName          string `json:"issuerName,omitempty"`
	NotValidBefore      string `json:"notValidBefore,omitempty"`
	NotValidAfter       string `json:"notValidAfter,omitempty"`
	SignatureAlgorithm  string `json:"signatureAlgorithmRef,omitempty"`
	SubjectPublicKeyRef string `json:"subjectPublicKeyRef,omitempty"`
	CertificateFormat   string `json:"certificateFormat,omitempty"`
}

type cdxMaterialProps struct {
	Type         string `json:"type"`
	AlgorithmRef string `json:"algorithmRef,omitempty"`
	Size         int    `json:"size,omitempty"`
	Format       string `json:"format,omitempty"`
}

type cdxProtocolProps struct {
	Type           string   `json:"type"`
	Version        string   `json:"version,omitempty"`
	CryptoRefArray []string `json:"cryptoRefArray,omitempty"`
}

type cdxEvidence struct {
	Occurrences []cdxOccurrence `json:"occurrences,omitempty"`
}

type cdxOccurrence struct {
	Location          string `json:"location"`
	Line              int    `json:"line,omitempty"`
	AdditionalContext string `json:"additionalContext,omitempty"`
}

type cdxProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type cdxDependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
}

var cdxFunctions = map[string]string{
	"keygen": "keygen", "encrypt": "encrypt", "decrypt": "decrypt", "sign": "sign", "verify": "verify",
	"digest": "digest", "tag": "tag", "key-agree": "keyderive", "derive": "keyderive",
	"encapsulate": "encapsulate", "decapsulate": "decapsulate", "wrap": "encrypt",
}

var cdxModes = map[string]bool{"cbc": true, "ecb": true, "ccm": true, "gcm": true, "cfb": true, "ofb": true, "ctr": true}

var reSlug = regexp.MustCompile(`[^a-z0-9]+`)

func slug(s string) string {
	return strings.Trim(reSlug.ReplaceAllString(strings.ToLower(s), "-"), "-")
}

func uuid4() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func intPtr(v int) *int { return &v }

// CycloneDX writes a CycloneDX 1.6 CBOM. Findings that describe the same
// asset are merged into one component whose evidence lists every occurrence.
func CycloneDX(w io.Writer, res *scan.Result) error {
	target := filepath.Base(filepath.Clean(res.Target))
	if target == "." || target == "/" {
		target = "scanned-project"
	}
	bom := cdxBOM{
		Schema:       "http://cyclonedx.org/schema/bom-1.6.schema.json",
		BOMFormat:    "CycloneDX",
		SpecVersion:  "1.6",
		SerialNumber: "urn:uuid:" + uuid4(),
		Version:      1,
		Metadata: cdxMetadata{
			Timestamp: res.StartedAt.UTC().Format(time.RFC3339),
			Tools: cdxTools{Components: []*cdxComponent{{
				Type: "application", Name: "shorbreak", Version: res.Version, Publisher: "Shorbreak",
				ExternalRefs: []cdxExternalRef{{Type: "website", URL: "https://alissonpelizaro.github.io/shorbreak/"},
					{Type: "vcs", URL: "https://github.com/alissonpelizaro/shorbreak"}},
			}}},
			Component: &cdxComponent{Type: "application", BOMRef: "target", Name: target},
			Properties: []cdxProperty{
				{"shorbreak:profile", string(res.Profile)},
				{"shorbreak:readinessPercent", strconv.Itoa(res.Summary.Readiness)},
				{"shorbreak:publicKeyAssets", strconv.Itoa(res.Summary.PublicKeyAssets)},
				{"shorbreak:quantumSafeAssets", strconv.Itoa(res.Summary.QuantumSafe)},
				{"shorbreak:filesScanned", strconv.Itoa(res.Summary.FilesScanned)},
			},
		},
	}
	byKey := map[string]*cdxComponent{}
	worst := map[string]model.Severity{}
	refs := map[string]bool{}
	var order []string
	suppressed := map[string]int{}
	for _, f := range res.Findings {
		// Suppressed uses are still assets: keep them in the inventory, counted.
		key := assetKey(&f)
		if f.Suppressed {
			suppressed[key]++
		}
		c, ok := byKey[key]
		if !ok {
			c = component(&f)
			ref := c.BOMRef
			for i := 2; refs[ref]; i++ {
				ref = c.BOMRef + "-" + strconv.Itoa(i)
			}
			c.BOMRef = ref
			refs[ref] = true
			byKey[key] = c
			order = append(order, key)
		} else if c.CryptoProperties != nil && c.CryptoProperties.AlgorithmProperties != nil {
			ap := c.CryptoProperties.AlgorithmProperties
			if fn, ok := cdxFunctions[f.Function]; ok && !contains(ap.CryptoFunctions, fn) {
				ap.CryptoFunctions = append(ap.CryptoFunctions, fn)
				sort.Strings(ap.CryptoFunctions)
			}
		}
		if f.Location.Path != "" || f.Location.Endpoint != "" {
			if c.Evidence == nil {
				c.Evidence = &cdxEvidence{}
			}
			loc := f.Location.Path
			if loc == "" {
				loc = f.Location.Endpoint
			}
			c.Evidence.Occurrences = append(c.Evidence.Occurrences, cdxOccurrence{Location: loc, Line: f.Location.Line, AdditionalContext: f.Location.Snippet})
		}
		if f.Suppressed {
			setProp(c, "shorbreak:suppressedOccurrences", strconv.Itoa(suppressed[key]))
			continue
		}
		if s, ok := worst[key]; !ok || f.Severity > s {
			worst[key] = f.Severity
			setProp(c, "shorbreak:severity", f.Severity.String())
			setProp(c, "shorbreak:category", f.Category)
			if f.Deadline != "" {
				setProp(c, "shorbreak:deadline", f.Deadline)
			}
			if f.Remediation != "" {
				setProp(c, "shorbreak:remediation", f.Remediation)
			}
			if f.Risk != nil {
				setProp(c, "shorbreak:riskScore", strconv.Itoa(f.Risk.Score))
				setProp(c, "shorbreak:priority", f.Risk.Priority)
			}
		}
	}
	dep := cdxDependency{Ref: "target"}
	for _, k := range order {
		c := byKey[k]
		bom.Components = append(bom.Components, c)
		dep.DependsOn = append(dep.DependsOn, c.BOMRef)
	}
	if bom.Components == nil {
		bom.Components = []*cdxComponent{}
	}
	bom.Dependencies = []cdxDependency{dep}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(bom)
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

func setProp(c *cdxComponent, name, value string) {
	for i := range c.Properties {
		if c.Properties[i].Name == name {
			c.Properties[i].Value = value
			return
		}
	}
	c.Properties = append(c.Properties, cdxProperty{name, value})
}

func assetKey(f *model.Finding) string {
	switch {
	case f.Library != nil:
		return "lib|" + f.Library.Ecosystem + "|" + f.Library.Name + "|" + f.Library.Version
	case f.Certificate != nil:
		return "cert|" + f.Certificate.Subject + "|" + f.Certificate.SerialNumber
	case f.AssetType == model.AssetMaterial:
		return "mat|" + f.Location.Path + "|" + strconv.Itoa(f.Location.Line) + "|" + f.Algorithm
	case f.AssetType == model.AssetProtocol:
		return "proto|" + f.Algorithm + "|" + f.Location.Path + f.Location.Endpoint
	}
	return fmt.Sprintf("alg|%s|%d|%s|%s", f.Algorithm, f.KeySize, f.Curve, f.Primitive)
}

var purlTypes = map[string]string{"go": "golang", "pypi": "pypi", "npm": "npm", "maven": "maven", "cargo": "cargo", "native": "generic"}

func component(f *model.Finding) *cdxComponent {
	c := &cdxComponent{Type: "cryptographic-asset", Name: f.Display(), Description: f.Title}
	setProp(c, "shorbreak:quantumStatus", string(f.Status))
	setProp(c, "shorbreak:engine", f.Engine)
	setProp(c, "shorbreak:ruleId", f.RuleID)
	setProp(c, "shorbreak:confidence", f.Confidence)
	if len(f.Tags) > 0 {
		setProp(c, "shorbreak:tags", strings.Join(f.Tags, ","))
	}
	switch {
	case f.Library != nil:
		c.Type = "library"
		c.Name = f.Library.Name
		c.Version = f.Library.Version
		c.BOMRef = "lib/" + slug(f.Library.Ecosystem+"-"+f.Library.Name)
		if t := purlTypes[f.Library.Ecosystem]; t != "" {
			name := f.Library.Name
			if t == "maven" {
				name = strings.Replace(name, ":", "/", 1)
			}
			c.PURL = "pkg:" + t + "/" + name
			if f.Library.Version != "" {
				c.PURL += "@" + f.Library.Version
			}
		}
		setProp(c, "shorbreak:pqcSupport", f.Library.PQC)
		if f.Parameter != "" {
			setProp(c, "shorbreak:classicalAlgorithms", f.Parameter)
		}
		return c
	case f.Certificate != nil:
		c.BOMRef = "crypto/certificate/" + slug(f.Certificate.Subject+"-"+f.Certificate.SerialNumber)
		c.Name = f.Certificate.Subject
		if c.Name == "" {
			c.Name = "certificate"
		}
		c.CryptoProperties = &cdxCryptoProps{AssetType: "certificate", CertificateProps: &cdxCertificateProps{
			SubjectName: f.Certificate.Subject, IssuerName: f.Certificate.Issuer,
			NotValidBefore: f.Certificate.NotBefore, NotValidAfter: f.Certificate.NotAfter,
			CertificateFormat: "X.509",
		}}
		setProp(c, "shorbreak:signatureAlgorithm", f.Certificate.SignatureAlgorithm)
		setProp(c, "shorbreak:publicKeyAlgorithm", f.Certificate.PublicKeyAlgorithm)
		return c
	case f.AssetType == model.AssetMaterial:
		c.BOMRef = "crypto/key/" + slug(f.Display()+"-"+f.Location.Path+"-"+strconv.Itoa(f.Location.Line))
		typ := "public-key"
		if f.HasTag("private-key") {
			typ = "private-key"
		}
		if f.HasTag("keystore") {
			typ = "key"
		}
		mp := &cdxMaterialProps{Type: typ, Size: f.KeySize}
		if f.Parameter != "" {
			mp.Format = f.Parameter
		}
		c.CryptoProperties = &cdxCryptoProps{AssetType: "related-crypto-material", MaterialProps: mp, OID: f.OID}
		return c
	case f.AssetType == model.AssetProtocol:
		c.BOMRef = "crypto/protocol/" + slug(f.Algorithm+"-"+f.Location.Path+f.Location.Endpoint)
		typ := "other"
		if f.Protocol != nil {
			switch f.Protocol.Name {
			case "tls", "ssh", "ipsec", "ike":
				typ = f.Protocol.Name
			}
		}
		pp := &cdxProtocolProps{Type: typ}
		if f.Protocol != nil {
			pp.Version = f.Protocol.Version
			if len(f.Protocol.KeyExchanges) > 0 {
				setProp(c, "shorbreak:keyExchanges", strings.Join(f.Protocol.KeyExchanges, ","))
			}
			if len(f.Protocol.PQSupported) > 0 {
				setProp(c, "shorbreak:pqGroupsSupported", strings.Join(f.Protocol.PQSupported, ","))
			}
			if f.Protocol.Negotiated != "" {
				setProp(c, "shorbreak:negotiated", f.Protocol.Negotiated)
			}
		}
		c.CryptoProperties = &cdxCryptoProps{AssetType: "protocol", ProtocolProps: pp}
		return c
	}
	c.BOMRef = "crypto/algorithm/" + slug(f.Display()+"-"+string(f.Primitive))
	ap := &cdxAlgorithmProps{
		Primitive:              string(f.Primitive),
		ExecutionEnvironment:   "unknown",
		ImplementationPlatform: "unknown",
	}
	if f.KeySize > 0 {
		ap.ParameterSetIdentifier = strconv.Itoa(f.KeySize)
	}
	if f.Curve != "" {
		ap.Curve = f.Curve
	}
	if fn, ok := cdxFunctions[f.Function]; ok {
		ap.CryptoFunctions = []string{fn}
	}
	if al := kb.Default().ByName(f.Algorithm); al != nil {
		if al.QuantumLevel > 0 {
			ap.NISTQuantumLevel = intPtr(al.QuantumLevel)
		} else if f.Status == model.StatusVulnerable || f.Status == model.StatusBroken {
			ap.NISTQuantumLevel = intPtr(0)
		}
		bits := kb.ClassicalBits(f.Family, f.KeySize, f.Curve)
		if bits == 0 {
			bits = al.ClassicalBits
		}
		if bits > 0 {
			ap.ClassicalSecurityLevel = intPtr(bits)
		}
	}
	if m := strings.ToLower(f.Parameter); cdxModes[m] {
		ap.Mode = m
	}
	if f.Parameter != "" && !cdxModes[strings.ToLower(f.Parameter)] {
		setProp(c, "shorbreak:parameter", f.Parameter)
	}
	c.CryptoProperties = &cdxCryptoProps{AssetType: "algorithm", AlgorithmProperties: ap, OID: f.OID}
	return c
}
