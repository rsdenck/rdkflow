package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"os"
	"strings"

	"rdkflow/internal/collector"
	"rdkflow/internal/model"
)

func postFlow(endpoint string, f model.Flow) {
	b, _ := json.Marshal(f)
	req, _ := http.NewRequest("POST", endpoint, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err == nil {
		resp.Body.Close()
	}
}

func postFlows(endpoint string, flows []model.Flow) {
	for _, f := range flows {
		postFlow(endpoint, f)
	}
}

func listenUDP(addr, endpoint string, c *collector.Collector) {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		log.Printf("rdkipfixd listen error %s: %v", addr, err)
		return
	}
	log.Printf("rdkipfixd listening on %s -> %s (nfv5/nfv9/ipfix/sflow)", addr, endpoint)
	buf := make([]byte, 65535)
	for {
		n, raddr, err := pc.ReadFrom(buf)
		if err != nil {
			continue
		}
		data := make([]byte, n)
		copy(data, buf[:n])
		if len(data) < 2 {
			continue
		}
		exporter := raddr.String()
		version := binary.BigEndian.Uint16(data[0:2])
		var flows []model.Flow
		switch version {
		case 5:
			flows = c.ParseNetFlowV5(data, exporter)
		case 9:
			flows = c.ParseNetFlowV9(data, exporter)
		case 10:
			flows = c.ParseIPFIX(data, exporter)
		default:
			if len(data) >= 4 && binary.BigEndian.Uint32(data[0:4]) == 5 {
				flows = c.ParseSFlow(data, exporter)
			}
		}
		if len(flows) > 0 {
			postFlows(endpoint, flows)
		}
	}
}

func main() {
	endpoint := "http://127.0.0.1:9292/api/ingest/flow"
	if v := os.Getenv("RDKFLOW_ENDPOINT"); v != "" {
		endpoint = v
	}
	statsAddr := os.Getenv("RDKIPFIX_STATS_ADDR")
	if statsAddr == "" {
		statsAddr = "127.0.0.1:9502"
	}
	c := collector.New()

	go func() {
		mux := http.NewServeMux()
		mux.HandleFunc("/api/exporters", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"ok": true, "exporters": c.ExporterStats()})
		})
		mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"ok": true, "service": "rdkipfixd"})
		})
		log.Printf("rdkipfixd stats listening on %s", statsAddr)
		if err := http.ListenAndServe(statsAddr, mux); err != nil {
			log.Printf("rdkipfixd stats error: %v", err)
		}
	}()

	ports := []string{":2055", ":4739", ":6343"}
	if v := os.Getenv("RDKIPFIX_LISTEN"); v != "" {
		parts := strings.Split(v, ",")
		ports = []string{}
		for _, x := range parts {
			x = strings.TrimSpace(x)
			if x != "" {
				ports = append(ports, x)
			}
		}
	}
	for i, p := range ports {
		if i == len(ports)-1 {
			listenUDP(p, endpoint, c)
		} else {
			go listenUDP(p, endpoint, c)
		}
	}
}
