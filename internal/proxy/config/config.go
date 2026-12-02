package config

import (
	"encoding/json"
	"os"
	"time"
)

type Config struct {
	ListenAddr    string        `json:"listen_addr"`
	ReadTimeout   time.Duration `json:"read_timeout"`
	WriteTimeout  time.Duration `json:"write_timeout"`
	IdleTimeout   time.Duration `json:"idle_timeout"`
	UpstreamTimeout time.Duration `json:"upstream_timeout"`
	Upstreams     []UpstreamConfig `json:"upstreams"`
	HealthCheck   HealthCheckConfig `json:"health_check"`
	TLS           TLSConfig `json:"tls"`
	Security      SecurityConfig `json:"security"`
}

type UpstreamConfig struct {
	Name      string `json:"name"`
	URL       string `json:"url"`
	Weight    int    `json:"weight"`
	MaxConns  int    `json:"max_conns"`
}

type HealthCheckConfig struct {
	Enabled  bool          `json:"enabled"`
	Interval time.Duration `json:"interval"`
	Path     string        `json:"path"`
	Timeout  time.Duration `json:"timeout"`
}

type TLSConfig struct {
	Enabled           bool   `json:"enabled"`
	CertDir           string `json:"cert_dir"`
	AutoCert          bool   `json:"auto_cert"`
	InsecureSkipVerify bool  `json:"insecure_skip_verify"`
}

type SecurityConfig struct {
	Rules []SecurityRule `json:"rules"`
}

type SecurityRule struct {
	ID      string `json:"id"`
	Type    string `json:"type"` // rate_limit, block_ip, allow_ip, block_country
	Value   string `json:"value"`
	Limit   int    `json:"limit"`
	Window  int    `json:"window"` // seconds
	Action  string `json:"action"` // allow, deny, challenge
}

func DefaultConfig() *Config {
	return &Config{
		ListenAddr:        ":8080",
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		UpstreamTimeout:   30 * time.Second,
		Upstreams:         []UpstreamConfig{},
		HealthCheck: HealthCheckConfig{
			Enabled:  true,
			Interval: 10 * time.Second,
			Path:     "/health",
			Timeout:  5 * time.Second,
		},
		TLS: TLSConfig{
			Enabled:           false,
			AutoCert:          false,
			InsecureSkipVerify: false,
		},
		Security: SecurityConfig{
			Rules: []SecurityRule{},
		},
	}
}

func (c *Config) Load(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, c)
}
