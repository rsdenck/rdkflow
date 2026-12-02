package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"time"

	"rdkflow/internal/model"
	"rdkflow/internal/probe"
)

var flowEndpoint string

func postProbeResult(r probe.Result) {
	if flowEndpoint == "" { return }
	p := model.ProbeResult{
		ID:       fmt.Sprintf("probe-%d", time.Now().UnixNano()),
		Timestamp: time.Now().UTC(),
		Target:   r.Target,
		Type:     r.Type,
		Success:  r.Success,
		Latency:  r.Latency,
		Port:     r.Port,
		Error:    r.Error,
	}
	b, _ := json.Marshal(p)
	http.Post(flowEndpoint, "application/json", bytes.NewReader(b))
}

func main() {
	listen := ":9503"
	if v := os.Getenv("RDKPROBE_ADDR"); v != "" { listen = v }
	flowEndpoint = os.Getenv("RDKFLOW_ENDPOINT")

	pr := probe.New()
	if v := os.Getenv("RDKPROBE_TIMEOUT"); v != "" {
		if d, err := time.ParseDuration(v); err == nil { pr.SetTimeout(d) }
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"ok":true,"service":"rdkprobe"}`))
	})
	mux.HandleFunc("/api/probe/icmp", func(w http.ResponseWriter, r *http.Request) {
		target := r.URL.Query().Get("target")
		if target == "" { http.Error(w, "target required", 400); return }
		res := pr.ICMP(target)
		go postProbeResult(res)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": res})
	})
	mux.HandleFunc("/api/probe/tcp", func(w http.ResponseWriter, r *http.Request) {
		target := r.URL.Query().Get("target")
		port, _ := strconv.ParseUint(r.URL.Query().Get("port"), 10, 16)
		if target == "" { http.Error(w, "target required", 400); return }
		res := pr.TCP(target, uint16(port))
		go postProbeResult(res)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": res})
	})
	mux.HandleFunc("/api/probe/dns", func(w http.ResponseWriter, r *http.Request) {
		target := r.URL.Query().Get("target")
		if target == "" { http.Error(w, "target required", 400); return }
		res := pr.DNS(target)
		go postProbeResult(res)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": res})
	})
	mux.HandleFunc("/api/probe/http", func(w http.ResponseWriter, r *http.Request) {
		url := r.URL.Query().Get("url")
		if url == "" { http.Error(w, "url required", 400); return }
		res := pr.HTTP(url)
		go postProbeResult(res)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": res})
	})

	log.Printf("rdkprobe listening on %s", listen)
	if flowEndpoint != "" { log.Printf("rdkprobe flow endpoint: %s", flowEndpoint) }
	log.Fatal(http.ListenAndServe(listen, mux))
}
