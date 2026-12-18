package report

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/alissonpelizaro/shorbreak/internal/policy"
	"github.com/alissonpelizaro/shorbreak/internal/scan"
)

func corpusResult(t *testing.T) *scan.Result {
	t.Helper()
	profile, _ := policy.ParseProfile("nist-ir-8547")
	res, err := scan.Run(scan.Options{
		Root: "../../bench/testdata/corpus", Profile: profile,
		Now: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) == 0 {
		t.Fatal("corpus produced no findings")
	}
	return res
}

func compile(t *testing.T, main string, extra ...string) *jsonschema.Schema {
	t.Helper()
	c := jsonschema.NewCompiler()
	for _, name := range append([]string{main}, extra...) {
		f, err := os.Open(filepath.Join("testdata", "schema", name))
		if err != nil {
			t.Fatal(err)
		}
		doc, err := jsonschema.UnmarshalJSON(f)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		id, _ := doc.(map[string]any)["$id"].(string)
		if id == "" {
			id = "http://cyclonedx.org/schema/" + name
		}
		if err := c.AddResource(id, doc); err != nil {
			t.Fatal(err)
		}
		if name == main {
			main = id
		}
	}
	s, err := c.Compile(main)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func validate(t *testing.T, s *jsonschema.Schema, data []byte) {
	t.Helper()
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Validate(doc); err != nil {
		t.Fatalf("schema validation failed:\n%v", err)
	}
}

func TestCycloneDXValidatesAgainstSchema(t *testing.T) {
	res := corpusResult(t)
	var buf bytes.Buffer
	if err := CycloneDX(&buf, res); err != nil {
		t.Fatal(err)
	}
	validate(t, compile(t, "bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json"), buf.Bytes())

	var bom struct {
		SpecVersion string `json:"specVersion"`
		Components  []struct {
			Type             string `json:"type"`
			Name             string `json:"name"`
			CryptoProperties *struct {
				AssetType string `json:"assetType"`
			} `json:"cryptoProperties"`
		} `json:"components"`
	}
	if err := json.Unmarshal(buf.Bytes(), &bom); err != nil {
		t.Fatal(err)
	}
	if bom.SpecVersion != "1.6" {
		t.Errorf("specVersion = %q", bom.SpecVersion)
	}
	assets := map[string]bool{}
	for _, c := range bom.Components {
		if c.Type == "cryptographic-asset" && c.CryptoProperties != nil {
			assets[c.CryptoProperties.AssetType] = true
		}
	}
	for _, want := range []string{"algorithm", "certificate", "protocol", "related-crypto-material"} {
		if !assets[want] {
			t.Errorf("no cryptographic-asset of assetType %q in BOM", want)
		}
	}
}

func TestSARIFValidatesAgainstSchema(t *testing.T) {
	res := corpusResult(t)
	var buf bytes.Buffer
	if err := SARIF(&buf, res); err != nil {
		t.Fatal(err)
	}
	validate(t, compile(t, "sarif-schema-2.1.0.json"), buf.Bytes())
	if !strings.Contains(buf.String(), `"security-severity"`) {
		t.Error("SARIF rules lack security-severity, GitHub code scanning would not rank them")
	}
}

func TestTextFormats(t *testing.T) {
	res := corpusResult(t)
	for _, format := range []string{"table", "markdown", "html", "json"} {
		var buf bytes.Buffer
		if err := Write(&buf, format, res, Options{}); err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		if !strings.Contains(buf.String(), "RSA") {
			t.Errorf("%s output does not mention RSA", format)
		}
	}
}

func TestNormalizeAliases(t *testing.T) {
	cases := map[string]string{"cbom": "cyclonedx", "cdx": "cyclonedx", "md": "markdown", "text": "table", "SARIF": "sarif"}
	for in, want := range cases {
		got, err := Normalize(in)
		if err != nil || got != want {
			t.Errorf("Normalize(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := Normalize("pdf"); err == nil {
		t.Error("Normalize(pdf) should fail")
	}
}
