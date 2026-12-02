package upstream

import (
	"testing"
)

func TestManagerAddAndGet(t *testing.T) {
	m := NewManager()
	m.Add("test-upstream", "http://10.0.0.1:8080", 1, 100)

	u, ok := m.Get("test-upstream")
	if !ok {
		t.Fatal("expected to find upstream")
	}
	if u.Name != "test-upstream" {
		t.Fatalf("expected name test-upstream, got %s", u.Name)
	}
	if u.URL != "http://10.0.0.1:8080" {
		t.Fatalf("expected url http://10.0.0.1:8080, got %s", u.URL)
	}
}

func TestManagerList(t *testing.T) {
	m := NewManager()
	m.Add("upstream-1", "http://10.0.0.1:8080", 1, 100)
	m.Add("upstream-2", "http://10.0.0.2:8080", 2, 200)

	upstreams := m.List()
	if len(upstreams) != 2 {
		t.Fatalf("expected 2 upstreams, got %d", len(upstreams))
	}
}

func TestManagerSetHealth(t *testing.T) {
	m := NewManager()
	m.Add("test-upstream", "http://10.0.0.1:8080", 1, 100)

	m.SetHealth("test-upstream", false)
	u, _ := m.Get("test-upstream")
	if u.Healthy {
		t.Fatal("upstream should be unhealthy")
	}
	if u.FailCount != 1 {
		t.Fatalf("expected fail_count 1, got %d", u.FailCount)
	}

	m.SetHealth("test-upstream", true)
	u, _ = m.Get("test-upstream")
	if !u.Healthy {
		t.Fatal("upstream should be healthy")
	}
	if u.FailCount != 0 {
		t.Fatalf("expected fail_count 0 after recovery, got %d", u.FailCount)
	}
}
