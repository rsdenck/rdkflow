package main

import (
	"bytes"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/gosnmp/gosnmp"
	"rdkflow/internal/snmp"
)

type SNMPMetric struct {
	Timestamp time.Time `json:"timestamp"`
	Target    string    `json:"target"`
	OID       string    `json:"oid"`
	Name      string    `json:"name"`
	Value     float64   `json:"value"`
	Unit      string    `json:"unit,omitempty"`
}

func post(endpoint string, m SNMPMetric) {
	b, _ := json.Marshal(m)
	req, _ := http.NewRequest("POST", endpoint, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err == nil {
		resp.Body.Close()
	}
}

func postBatch(endpoint string, ms []SNMPMetric) {
	for _, m := range ms {
		post(endpoint, m)
	}
}

func main() {
	target := os.Getenv("RDKSNMP_TARGET")
	if target == "" {
		target = "127.0.0.1"
	}
	community := os.Getenv("RDKSNMP_COMMUNITY")
	if community == "" {
		community = "public"
	}
	endpoint := os.Getenv("RDKFLOW_ENDPOINT")
	if endpoint == "" {
		endpoint = "http://127.0.0.1:9500/api/ingest/snmp"
	}
	interval := 30 * time.Second
	if v := os.Getenv("RDKSNMP_INTERVAL"); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			interval = d
		}
	}
	engine := snmp.New()

	log.Printf("rdksnmpd (gosnmp+delta) polling %s every %s -> %s", target, interval, endpoint)
	for {
		samples := engine.PollOnce(target, community)
		var out []SNMPMetric
		for _, s := range samples {
			unit := "count/s"
			name := s.Name
			if strings.HasPrefix(name, "ifInOctets") || strings.HasPrefix(name, "ifOutOctets") {
				if s.IsRate64 || strings.HasSuffix(s.Name, "64") {
					unit = "bps"
				} else {
					unit = "bps"
				}
				if strings.HasSuffix(name, "Util") || strings.Contains(name, "Util") {
					unit = "%"
				}
				// octets samples are already utilization % if speed known; else bps
				if s.IsRate64 || strings.HasSuffix(s.Name, "64") || !strings.HasPrefix(name, "if") {
					unit = "bps"
				}
			}
			out = append(out, SNMPMetric{
				Timestamp: s.Timestamp,
				Target:    target,
				OID:       s.OID,
				Name:      name,
				Value:     s.Value,
				Unit:      unit,
			})
		}
		// also post raw gauge values (ifSpeed, ifOperStatus)
		g := &gosnmp.GoSNMP{Target: target, Port: 161, Community: community, Version: gosnmp.Version2c, Timeout: 3 * time.Second, Retries: 1}
		if err := g.Connect(); err == nil {
			req := []string{".1.3.6.1.2.1.2.2.1.5.1", ".1.3.6.1.2.1.2.2.1.8.1"}
			pkt, err := g.Get(req)
			if err == nil {
				for _, v := range pkt.Variables {
					if f, ok := toFloat(v.Value); ok {
						nm := "ifSpeed"
						if v.Name == ".1.3.6.1.2.1.2.2.1.8.1" {
							nm = "ifOperStatus"
						}
						out = append(out, SNMPMetric{Timestamp: time.Now().UTC(), Target: target, OID: v.Name, Name: nm, Value: f, Unit: "bps"})
						if v.Name == ".1.3.6.1.2.1.2.2.1.5.1" {
							engine.SetInterfaceSpeed(target, v.Name, f)
						}
					}
				}
			}
			g.Conn.Close()
		}
		postBatch(endpoint, out)
		time.Sleep(interval)
	}
}

func toFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case int:
		return float64(n), true
	case int32:
		return float64(n), true
	case int64:
		return float64(n), true
	case uint:
		return float64(n), true
	case uint32:
		return float64(n), true
	case uint64:
		return float64(n), true
	case float64:
		return n, true
	case []byte:
		var r uint64
		for _, b := range n {
			r = r<<8 | uint64(b)
		}
		return float64(r), true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(string(n)), 64)
		return f, err == nil
	default:
		return 0, false
	}
}
