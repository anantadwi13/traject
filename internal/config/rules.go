package config

import (
	"os"

	"gopkg.in/yaml.v3"
)

type RawRule struct {
	Match   string            `yaml:"match"`
	Headers map[string]string `yaml:"headers"`
}

type RawRules struct {
	Rules []RawRule `yaml:"rules"`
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
