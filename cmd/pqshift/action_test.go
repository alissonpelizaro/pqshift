package main

import (
	"os"
	"testing"

	"gopkg.in/yaml.v3"
)

// The repository root doubles as a GitHub Action; a YAML error there breaks every user's workflow.
func TestActionManifestParses(t *testing.T) {
	raw, err := os.ReadFile("../../action.yml")
	if err != nil {
		t.Fatal(err)
	}
	var action struct {
		Name    string                       `yaml:"name"`
		Inputs  map[string]map[string]string `yaml:"inputs"`
		Outputs map[string]map[string]string `yaml:"outputs"`
		Runs    struct {
			Using string           `yaml:"using"`
			Steps []map[string]any `yaml:"steps"`
		} `yaml:"runs"`
	}
	if err := yaml.Unmarshal(raw, &action); err != nil {
		t.Fatalf("action.yml: %v", err)
	}
	if action.Runs.Using != "composite" || len(action.Runs.Steps) == 0 {
		t.Fatalf("action.yml: expected a composite action with steps, got %q with %d steps", action.Runs.Using, len(action.Runs.Steps))
	}
	for _, in := range []string{"path", "fail-on", "profile", "baseline", "config", "upload-sarif", "upload-cbom", "args"} {
		if _, ok := action.Inputs[in]; !ok {
			t.Errorf("action.yml: missing input %q", in)
		}
	}
}
