package config

import (
	"os"

	"gopkg.in/yaml.v3"
)

const (
	DefaultListenAddr            = ":8080"
	DefaultReloadIntervalSeconds = 5
)

type Config struct {
	ListenAddr            string `yaml:"listen_addr"`
	CACertFile            string `yaml:"ca_cert_file"`
	CAKeyFile             string `yaml:"ca_key_file"`
	UpstreamCADir         string `yaml:"upstream_ca_dir"`
	ReloadIntervalSeconds int    `yaml:"reload_interval_seconds"`
}

// LoadConfig reads config.yaml from path. If the file does not exist, it
// returns a Config with built-in defaults and no error, so traject can
// run before the file has been created.
func LoadConfig(path string) (*Config, error) {
	cfg := &Config{
		ListenAddr:            DefaultListenAddr,
		ReloadIntervalSeconds: DefaultReloadIntervalSeconds,
	}

	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return cfg, nil
	}
	if err != nil {
		return nil, err
	}

	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, err
	}

	if cfg.ListenAddr == "" {
		cfg.ListenAddr = DefaultListenAddr
	}
	if cfg.ReloadIntervalSeconds == 0 {
		cfg.ReloadIntervalSeconds = DefaultReloadIntervalSeconds
	}

	return cfg, nil
}
