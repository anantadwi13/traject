package config

import (
	"os"

	"gopkg.in/yaml.v3"
)

// Matcher describes which requests a rule applies to. Every field is
// optional; an omitted field matches any value for that dimension (e.g.
// an omitted Host matches every host).
type Matcher struct {
	Proto             string   `yaml:"proto,omitempty"`
	Host              string   `yaml:"host,omitempty"`
	Path              string   `yaml:"path,omitempty"`
	PathCaseSensitive bool     `yaml:"path_case_sensitive,omitempty"`
	Methods           []string `yaml:"methods,omitempty"`
}

// InjectSpec holds the headers to set on one side (request or response)
// of a matched, allowed request.
type InjectSpec struct {
	Headers map[string]string `yaml:"headers,omitempty"`
}

// InjectRule holds the optional request- and response-side header
// injection for a matched, allowed request.
type InjectRule struct {
	Request  *InjectSpec `yaml:"request,omitempty"`
	Response *InjectSpec `yaml:"response,omitempty"`
}

// RawRule is one entry in rules.yaml, as parsed (uncompiled, unvalidated
// beyond YAML syntax).
type RawRule struct {
	Match  Matcher     `yaml:"match"`
	Action string      `yaml:"action,omitempty"`
	Inject *InjectRule `yaml:"inject,omitempty"`
}

// RawRules is the top-level rules.yaml document.
type RawRules struct {
	DefaultAction string    `yaml:"default_action,omitempty"`
	Rules         []RawRule `yaml:"rules"`
}

// LoadRules reads rules.yaml from path. If the file does not exist, it
// returns an empty RawRules and no error, so traject can start before
// any rules file has been created.
func LoadRules(path string) (*RawRules, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return &RawRules{}, nil
	}
	if err != nil {
		return nil, err
	}

	var raw RawRules
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	return &raw, nil
}
