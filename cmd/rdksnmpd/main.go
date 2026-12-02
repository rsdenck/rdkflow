package main

import (
	"bytes"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/gosnmp/gosnmp"
)

type SNMPMetric struct {
	Timestamp time.Time `json:"timestamp"`
	Target    string    `json:"target"`
	OID       string    `json:"oid"`
	Name      string    `json:"name"`
	Value     float64   `json:"value"`
}

func post(endpoint string, m SNMPMetric) {
	b, _ := json.Marshal(m)
	http.Post(endpoint, "application/json", bytes.NewReader(b))
}

func toFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case int: return float64(n), true
	case int32: return float64(n), true
	case int64: return float64(n), true
	case uint: return float64(n), true
	case uint32: return float64(n), true
	case uint64: return float64(n), true
	case float64: return n, true
	default: return 0, false
	}
}

func main() {
	target := os.Getenv("RDKSNMP_TARGET"); if target == "" { target = "127.0.0.1" }
	community := os.Getenv("RDKSNMP_COMMUNITY"); if community == "" { community = "public" }
	endpoint := os.Getenv("RDKFLOW_ENDPOINT"); if endpoint == "" { endpoint = "http://127.0.0.1:9500/api/ingest/snmp" }
	interval := 30 * time.Second

	oids := []struct{ Name, OID string }{
		{"sysUpTime", ".1.3.6.1.2.1.1.3.0"},
		{"ifInOctets", ".1.3.6.1.2.1.2.2.1.10.1"},
		{"ifOutOctets", ".1.3.6.1.2.1.2.2.1.16.1"},
		{"ifInErrors", ".1.3.6.1.2.1.2.2.1.14.1"},
		{"ifOutErrors", ".1.3.6.1.2.1.2.2.1.20.1"},
	}
	log.Printf("rdksnmpd (gosnmp) polling %s -> %s", target, endpoint)
	for {
		g := &gosnmp.GoSNMP{Target: target, Port: 161, Community: community, Version: gosnmp.Version2c, Timeout: 3 * time.Second, Retries: 1}
		if err := g.Connect(); err == nil {
			var req []string
			for _, o := range oids { req = append(req, o.OID) }
			pkt, err := g.Get(req)
			if err == nil {
				for i, v := range pkt.Variables {
					name := oids[i].Name; oid := oids[i].OID
					if f, ok := toFloat(v.Value); ok {
						post(endpoint, SNMPMetric{Timestamp: time.Now().UTC(), Target: target, OID: oid, Name: name, Value: f})
					}
				}
			}
			g.Conn.Close()
		}
		time.Sleep(interval)
	}
}
