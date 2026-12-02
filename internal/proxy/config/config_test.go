package config

import (
	"testing"
)

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.ListenAddr != ":8080" {
		t.Fatalf("expected default listen addr :8080, got %s", cfg.ListenAddr)
	}
	if !cfg.HealthCheck.Enabled {
		t.Fatal("health check should be enabled by default")
	}
	if len(cfg.Upstreams) != 0 {
		t.Fatalf("expected no upstreams by default, got %d", len(cfg.Upstreams))
	}
}
