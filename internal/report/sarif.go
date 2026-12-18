package report

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/alissonpelizaro/shorbreak/internal/model"
	"github.com/alissonpelizaro/shorbreak/internal/scan"
)

const docsBase = "https://alissonpelizaro.github.io/shorbreak/docs/reference/categories/"

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name            string      `json:"name"`
	InformationURI  string      `json:"informationUri"`
	SemanticVersion string      `json:"semanticVersion,omitempty"`
	Rules           []sarifRule `json:"rules"`
}

type sarifText struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown,omitempty"`
}

type sarifRule struct {
	ID                   string         `json:"id"`
	Name                 string         `json:"name"`
	ShortDescription     sarifText      `json:"shortDescription"`
	FullDescription      sarifText      `json:"fullDescription"`
	HelpURI              string         `json:"helpUri"`
	Help                 sarifText      `json:"help"`
	DefaultConfiguration map[string]any `json:"defaultConfiguration"`
	Properties           map[string]any `json:"properties"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             sarifText         `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation map[string]string `json:"artifactLocation"`
	Region           *sarifRegion      `json:"region,omitempty"`
}

type sarifRegion struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn,omitempty"`
}

var securitySeverity = map[model.Severity]string{
	model.SeverityCritical: "9.0", model.SeverityHigh: "7.5", model.SeverityMedium: "5.5", model.SeverityLow: "3.0", model.SeverityInfo: "0.0",
}

func level(s model.Severity) string {
	switch {
	case s >= model.SeverityHigh:
		return "error"
	case s == model.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

// SARIF writes a SARIF 2.1.0 log. Rules are finding categories (PQS001...),
// so code-scanning alerts stay stable when detection rules change.
func SARIF(w io.Writer, res *scan.Result) error {
	run := sarifRun{Tool: sarifTool{Driver: sarifDriver{
		Name: "Shorbreak", InformationURI: "https://alissonpelizaro.github.io/shorbreak/", SemanticVersion: semver(res.Version),
	}}, Results: []sarifResult{}}
	index := map[string]int{}
	for i, c := range model.Categories {
		index[c.ID] = i
		run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, sarifRule{
			ID: c.ID, Name: c.Name,
			ShortDescription:     sarifText{Text: c.Title},
			FullDescription:      sarifText{Text: c.Description},
			HelpURI:              docsBase + "#" + c.ID,
			Help:                 sarifText{Text: c.Description, Markdown: fmt.Sprintf("**%s**\n\n%s\n\n[Documentation](%s#%s)", c.Title, c.Description, docsBase, c.ID)},
			DefaultConfiguration: map[string]any{"level": level(c.Severity)},
			Properties: map[string]any{
				"tags":              []string{"security", "cryptography", "post-quantum"},
				"security-severity": securitySeverity[c.Severity],
				"precision":         "high",
			},
		})
	}
	for _, f := range res.Visible(model.SeverityLow) {
		if f.Location.Path == "" {
			continue // endpoint findings have no source location
		}
		r := sarifResult{
			RuleID: f.Category, RuleIndex: index[f.Category], Level: level(f.Severity),
			Message: sarifText{Text: sarifMessage(&f)},
			Locations: []sarifLocation{{PhysicalLocation: sarifPhysical{
				ArtifactLocation: map[string]string{"uri": f.Location.Path, "uriBaseId": "%SRCROOT%"},
			}}},
			PartialFingerprints: map[string]string{"shorbreak/v1": f.ID},
			Properties: map[string]any{
				"algorithm": f.Display(), "quantumStatus": f.Status, "detectionRule": f.RuleID,
				"security-severity": securitySeverity[f.Severity],
			},
		}
		if f.Location.Line > 0 {
			r.Locations[0].PhysicalLocation.Region = &sarifRegion{StartLine: f.Location.Line, StartColumn: f.Location.Column}
		}
		if f.Risk != nil {
			r.Properties["priority"] = f.Risk.Priority
			r.Properties["riskScore"] = f.Risk.Score
		}
		run.Results = append(run.Results, r)
	}
	log := sarifLog{Schema: "https://json.schemastore.org/sarif-2.1.0.json", Version: "2.1.0", Runs: []sarifRun{run}}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(log)
}

func sarifMessage(f *model.Finding) string {
	msg := f.Title + "."
	if f.Message != "" {
		msg += " " + f.Message
	}
	if f.Remediation != "" {
		msg += " Fix: " + f.Remediation
	}
	if f.Deadline != "" {
		msg += " (" + f.Deadline + ")"
	}
	return msg
}

func semver(v string) string {
	if len(v) > 0 && v[0] == 'v' {
		v = v[1:]
	}
	if v == "dev" || v == "" {
		return "0.0.0-dev"
	}
	return v
}
