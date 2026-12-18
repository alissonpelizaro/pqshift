// Package deps inventories cryptographic dependencies and the runtime
// versions that decide default key exchange (Go toolchain, OpenSSL).
package deps

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/BurntSushi/toml"
	"golang.org/x/mod/modfile"

	"github.com/alissonpelizaro/shorbreak/internal/kb"
	"github.com/alissonpelizaro/shorbreak/internal/model"
	"github.com/alissonpelizaro/shorbreak/internal/scanner"
)

// Engine parses dependency manifests.
type Engine struct{}

func New() *Engine { return &Engine{} }

func (e *Engine) Name() string { return "deps" }

type dep struct {
	ecosystem, name, version string
	line                     int
	dev                      bool
}

func (e *Engine) Wants(f *scanner.File) bool {
	b := f.Base()
	switch {
	case b == "go.mod", b == "pyproject.toml", b == "pipfile", b == "poetry.lock", b == "uv.lock",
		b == "package.json", b == "pom.xml", b == "build.gradle", b == "build.gradle.kts",
		b == "cargo.toml", b == "cargo.lock", b == "conanfile.txt", b == "vcpkg.json":
		return true
	case strings.HasPrefix(b, "requirements") && strings.HasSuffix(b, ".txt"), b == "constraints.txt":
		return true
	}
	return false
}

func (e *Engine) Scan(f *scanner.File, emit scanner.Emitter) error {
	data, err := f.Content()
	if err != nil {
		return err
	}
	var deps []dep
	b := f.Base()
	switch {
	case b == "go.mod":
		return scanGoMod(f, data, emit)
	case b == "pyproject.toml", b == "pipfile":
		deps = parsePyProject(data, b)
	case b == "poetry.lock", b == "uv.lock", b == "cargo.lock":
		deps = parseLock(data, b)
	case b == "package.json":
		deps = parsePackageJSON(data)
	case b == "pom.xml":
		deps = parsePom(data)
	case b == "build.gradle", b == "build.gradle.kts":
		deps = parseGradle(data)
	case b == "cargo.toml":
		deps = parseCargo(data)
	case b == "conanfile.txt":
		deps = parseConan(data)
	case b == "vcpkg.json":
		deps = parseVcpkg(data)
	default:
		deps = parseRequirements(data)
	}
	lines := f.Lines()
	for _, d := range deps {
		if d.line == 0 {
			d.line = findLine(lines, d.name)
		}
		if fd, ok := libraryFinding(f, d, lines); ok {
			emit(fd)
		}
	}
	return nil
}

func findLine(lines []string, name string) int {
	short := name
	if i := strings.LastIndex(name, ":"); i >= 0 {
		short = name[i+1:]
	}
	for i, l := range lines {
		if strings.Contains(strings.ToLower(l), strings.ToLower(short)) {
			return i + 1
		}
	}
	return 0
}

func libraryFinding(f *scanner.File, d dep, lines []string) (model.Finding, bool) {
	lib := kb.Default().Library(d.ecosystem, d.name)
	if lib == nil {
		return model.Finding{}, false
	}
	status := model.StatusUnknown
	pqc := lib.PQC
	switch lib.PQC {
	case "yes":
		status = model.StatusSafe
	case "no":
		status = model.StatusVulnerable
	case "partial":
		status = model.StatusVulnerable
		if lib.PQCSince != "" && d.version != "" && CompareVersions(d.version, lib.PQCSince) >= 0 {
			pqc = "available"
		} else if lib.PQCSince != "" && d.version != "" {
			pqc = "upgrade-required"
		}
	}
	snippet := ""
	if d.line > 0 && d.line <= len(lines) {
		snippet = scanner.Snippet(lines[d.line-1])
	}
	fd := model.Finding{
		RuleID:     "deps." + d.ecosystem,
		Engine:     "deps",
		AssetType:  model.AssetMaterial,
		Algorithm:  d.name,
		Family:     "library",
		Primitive:  model.PrimitiveOther,
		Function:   "library",
		Status:     status,
		Confidence: lib.Confidence,
		Location:   model.Location{Path: f.Path, Line: d.line, Snippet: snippet},
		Library:    &model.LibraryInfo{Ecosystem: d.ecosystem, Name: d.name, Version: d.version, PQC: pqc},
	}
	ver := d.version
	if ver == "" {
		ver = "unpinned"
	}
	switch pqc {
	case "yes":
		fd.Title = fmt.Sprintf("Post-quantum library %s %s", d.name, ver)
	case "available":
		fd.Title = fmt.Sprintf("%s %s supports ML-KEM/ML-DSA", d.name, ver)
	case "upgrade-required":
		fd.Title = fmt.Sprintf("%s %s predates post-quantum support (%s+)", d.name, ver, lib.PQCSince)
	case "no":
		fd.Title = fmt.Sprintf("%s %s provides only classical public-key algorithms", d.name, ver)
	default:
		fd.Title = fmt.Sprintf("Cryptographic library %s %s", d.name, ver)
	}
	fd.Message = lib.Note
	if len(lib.Classical) > 0 {
		fd.Parameter = strings.Join(lib.Classical, ", ")
	}
	if d.dev {
		fd.AddTag("dev-dependency")
	}
	fd.AddTag("library")
	return fd, true
}

var reNum = regexp.MustCompile(`\d+(\.\d+)*`)

// CompareVersions compares dotted numeric versions, ignoring prefixes such as
// "v", "go" or range operators. It returns -1, 0 or 1.
func CompareVersions(a, b string) int {
	pa := strings.Split(reNum.FindString(a), ".")
	pb := strings.Split(reNum.FindString(b), ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

// ------------------------------------------------------------------ go.mod

func scanGoMod(f *scanner.File, data []byte, emit scanner.Emitter) error {
	// Parse keeps godebug directives; ParseLax drops them but tolerates
	// files from newer Go releases, so it is only the fallback.
	mf, err := modfile.Parse(f.Path, data, nil)
	if err != nil {
		if mf, err = modfile.ParseLax(f.Path, data, nil); err != nil {
			return nil
		}
	}
	lines := f.Lines()
	if mf.Go != nil {
		emit(goToolchainFinding(f, mf.Go.Version, mf.Go.Syntax.Start.Line, lines))
	}
	for _, gd := range mf.Godebug {
		if (gd.Key == "tlsmlkem" && gd.Value == "0") || (gd.Key == "default" && CompareVersions(gd.Value, "go1.24") < 0) {
			fd := runtimeFinding(f, "X25519", gd.Syntax.Start.Line, lines)
			fd.RuleID = "deps.go.godebug-disables-mlkem"
			fd.Title = fmt.Sprintf("godebug %s=%s disables the X25519MLKEM768 hybrid", gd.Key, gd.Value)
			fd.Message = "This GODEBUG setting turns off Go's default post-quantum key exchange in crypto/tls."
			fd.AddTag("disables-pq-default")
			emit(fd)
		}
	}
	for _, r := range mf.Require {
		d := dep{ecosystem: "go", name: r.Mod.Path, version: r.Mod.Version, line: r.Syntax.Start.Line}
		if fd, ok := libraryFinding(f, d, lines); ok {
			if r.Indirect {
				fd.AddTag("indirect")
			}
			emit(fd)
		}
	}
	return nil
}

func runtimeFinding(f *scanner.File, alg string, line int, lines []string) model.Finding {
	m := kb.Default().Normalize(alg)
	m.Function = "key-agree"
	snippet := ""
	if line > 0 && line <= len(lines) {
		snippet = scanner.Snippet(lines[line-1])
	}
	fd := scanner.New(m, "deps", "deps.go.toolchain", model.Location{Path: f.Path, Line: line, Snippet: snippet})
	fd.AssetType = model.AssetProtocol
	fd.Confidence = "medium"
	fd.Protocol = &model.ProtocolInfo{Name: "tls", Negotiated: m.Algorithm.Name}
	fd.AddTag("runtime-default")
	return fd
}

func goToolchainFinding(f *scanner.File, version string, line int, lines []string) model.Finding {
	if CompareVersions(version, "1.24") >= 0 {
		fd := runtimeFinding(f, "X25519MLKEM768", line, lines)
		fd.Title = fmt.Sprintf("Go %s: crypto/tls prefers X25519MLKEM768 by default", version)
		fd.Message = "Go 1.24+ enables the X25519MLKEM768 hybrid key exchange by default unless CurvePreferences or GODEBUG overrides it."
		return fd
	}
	fd := runtimeFinding(f, "X25519", line, lines)
	fd.Title = fmt.Sprintf("Go %s: crypto/tls uses classical key exchange by default", version)
	fd.Message = "Go versions before 1.24 negotiate classical ECDHE only. Go 1.24+ adds crypto/mlkem and enables X25519MLKEM768 by default."
	fd.Remediation = "Raise the go directive to 1.24 or later (1.26+ adds SecP256r1MLKEM768 and SecP384r1MLKEM1024)."
	return fd
}

// --------------------------------------------------------------- python

var reReq = regexp.MustCompile(`^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?:(==|>=|~=|<=|>|<|!=)\s*([0-9][^\s,;#]*))?`)

func parseRequirements(data []byte) []dep {
	var out []dep
	for i, l := range strings.Split(string(data), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, "-") {
			continue
		}
		if m := reReq.FindStringSubmatch(l); m != nil {
			out = append(out, dep{ecosystem: "pypi", name: strings.ToLower(m[1]), version: m[3], line: i + 1})
		}
	}
	return out
}

func parsePEP508(s string) (string, string) {
	m := reReq.FindStringSubmatch(s)
	if m == nil {
		return "", ""
	}
	return strings.ToLower(m[1]), m[3]
}

func parsePyProject(data []byte, base string) []dep {
	var doc map[string]any
	if _, err := toml.Decode(string(data), &doc); err != nil {
		return nil
	}
	var out []dep
	add := func(name, ver string, dev bool) {
		if name != "" && name != "python" {
			out = append(out, dep{ecosystem: "pypi", name: strings.ToLower(name), version: ver, dev: dev})
		}
	}
	if base == "pipfile" {
		for sect, dev := range map[string]bool{"packages": false, "dev-packages": true} {
			if t, ok := doc[sect].(map[string]any); ok {
				for k, v := range t {
					add(k, versionOf(v), dev)
				}
			}
		}
		return out
	}
	if p, ok := doc["project"].(map[string]any); ok {
		if list, ok := p["dependencies"].([]any); ok {
			for _, x := range list {
				n, v := parsePEP508(fmt.Sprint(x))
				add(n, v, false)
			}
		}
		if opt, ok := p["optional-dependencies"].(map[string]any); ok {
			for _, grp := range opt {
				if list, ok := grp.([]any); ok {
					for _, x := range list {
						n, v := parsePEP508(fmt.Sprint(x))
						add(n, v, true)
					}
				}
			}
		}
	}
	if tool, ok := doc["tool"].(map[string]any); ok {
		if poetry, ok := tool["poetry"].(map[string]any); ok {
			if t, ok := poetry["dependencies"].(map[string]any); ok {
				for k, v := range t {
					add(k, versionOf(v), false)
				}
			}
		}
	}
	return out
}

func versionOf(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimLeft(x, "^~=>< ")
	case map[string]any:
		if s, ok := x["version"].(string); ok {
			return strings.TrimLeft(s, "^~=>< ")
		}
	}
	return ""
}

func parseLock(data []byte, base string) []dep {
	var doc struct {
		Package []struct {
			Name    string `toml:"name"`
			Version string `toml:"version"`
		} `toml:"package"`
	}
	if _, err := toml.Decode(string(data), &doc); err != nil {
		return nil
	}
	eco := "pypi"
	if base == "cargo.lock" {
		eco = "cargo"
	}
	var out []dep
	for _, p := range doc.Package {
		out = append(out, dep{ecosystem: eco, name: strings.ToLower(p.Name), version: p.Version})
	}
	return out
}

// ---------------------------------------------------------------- npm

func parsePackageJSON(data []byte) []dep {
	var pkg struct {
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
	}
	if json.Unmarshal(data, &pkg) != nil {
		return nil
	}
	var out []dep
	for n, v := range pkg.Dependencies {
		out = append(out, dep{ecosystem: "npm", name: n, version: strings.TrimLeft(v, "^~=>< ")})
	}
	for n, v := range pkg.DevDependencies {
		out = append(out, dep{ecosystem: "npm", name: n, version: strings.TrimLeft(v, "^~=>< "), dev: true})
	}
	return out
}

// -------------------------------------------------------------- maven

func parsePom(data []byte) []dep {
	var pom struct {
		Properties struct {
			Items []struct {
				XMLName xml.Name
				Value   string `xml:",chardata"`
			} `xml:",any"`
		} `xml:"properties"`
		Dependencies []struct {
			GroupID    string `xml:"groupId"`
			ArtifactID string `xml:"artifactId"`
			Version    string `xml:"version"`
			Scope      string `xml:"scope"`
		} `xml:"dependencies>dependency"`
		Managed []struct {
			GroupID    string `xml:"groupId"`
			ArtifactID string `xml:"artifactId"`
			Version    string `xml:"version"`
		} `xml:"dependencyManagement>dependencies>dependency"`
	}
	if xml.Unmarshal(data, &pom) != nil {
		return nil
	}
	props := map[string]string{}
	for _, it := range pom.Properties.Items {
		props[it.XMLName.Local] = strings.TrimSpace(it.Value)
	}
	resolve := func(v string) string {
		v = strings.TrimSpace(v)
		if strings.HasPrefix(v, "${") && strings.HasSuffix(v, "}") {
			return props[v[2:len(v)-1]]
		}
		return v
	}
	var out []dep
	for _, d := range pom.Dependencies {
		out = append(out, dep{ecosystem: "maven", name: d.GroupID + ":" + d.ArtifactID, version: resolve(d.Version), dev: d.Scope == "test"})
	}
	for _, d := range pom.Managed {
		out = append(out, dep{ecosystem: "maven", name: d.GroupID + ":" + d.ArtifactID, version: resolve(d.Version)})
	}
	return out
}

var reGradle = regexp.MustCompile(`(?m)^\s*(\w+)\s*\(?\s*["']([\w.\-]+):([\w.\-]+)(?::([\w.\-]+))?["']`)

func parseGradle(data []byte) []dep {
	var out []dep
	for _, m := range reGradle.FindAllStringSubmatchIndex(string(data), -1) {
		s := string(data)
		conf := s[m[2]:m[3]]
		d := dep{ecosystem: "maven", name: s[m[4]:m[5]] + ":" + s[m[6]:m[7]], dev: strings.HasPrefix(conf, "test")}
		if m[8] >= 0 {
			d.version = s[m[8]:m[9]]
		}
		d.line = 1 + strings.Count(s[:m[0]], "\n")
		out = append(out, d)
	}
	return out
}

// --------------------------------------------------------------- cargo

func parseCargo(data []byte) []dep {
	var doc map[string]any
	if _, err := toml.Decode(string(data), &doc); err != nil {
		return nil
	}
	var out []dep
	for sect, dev := range map[string]bool{"dependencies": false, "dev-dependencies": true} {
		if t, ok := doc[sect].(map[string]any); ok {
			for k, v := range t {
				out = append(out, dep{ecosystem: "cargo", name: k, version: versionOf(v), dev: dev})
			}
		}
	}
	return out
}

// ------------------------------------------------------------ C / C++

func parseConan(data []byte) []dep {
	var out []dep
	in := false
	for i, l := range strings.Split(string(data), "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "[") {
			in = l == "[requires]"
			continue
		}
		if in && l != "" && !strings.HasPrefix(l, "#") {
			name, ver, _ := strings.Cut(l, "/")
			ver, _, _ = strings.Cut(ver, "@")
			out = append(out, dep{ecosystem: "native", name: strings.ToLower(name), version: ver, line: i + 1})
		}
	}
	return out
}

func parseVcpkg(data []byte) []dep {
	var v struct {
		Dependencies []json.RawMessage `json:"dependencies"`
		Overrides    []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"overrides"`
	}
	if json.Unmarshal(data, &v) != nil {
		return nil
	}
	versions := map[string]string{}
	for _, o := range v.Overrides {
		versions[o.Name] = o.Version
	}
	var out []dep
	for _, raw := range v.Dependencies {
		var name string
		if json.Unmarshal(raw, &name) != nil {
			var obj struct {
				Name string `json:"name"`
			}
			_ = json.Unmarshal(raw, &obj)
			name = obj.Name
		}
		if name != "" {
			out = append(out, dep{ecosystem: "native", name: strings.ToLower(name), version: versions[name]})
		}
	}
	return out
}
