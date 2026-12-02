package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
	"strconv"
	"time"

	"rdkflow/internal/probe"
)

func main() {
	listen := ":9503"
	if v := os.Getenv("RDKPROBE_ADDR"); v != "" { listen = v }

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
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": pr.ICMP(target)})
	})
	mux.HandleFunc("/api/probe/tcp", func(w http.ResponseWriter, r *http.Request) {
		target := r.URL.Query().Get("target")
		port, _ := strconv.ParseUint(r.URL.Query().Get("port"), 10, 16)
		if target == "" { http.Error(w, "target required", 400); return }
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": pr.TCP(target, uint16(port))})
	})
	mux.HandleFunc("/api/probe/dns", func(w http.ResponseWriter, r *http.Request) {
		target := r.URL.Query().Get("target")
		if target == "" { http.Error(w, "target required", 400); return }
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": pr.DNS(target)})
	})
	mux.HandleFunc("/api/probe/http", func(w http.ResponseWriter, r *http.Request) {
		url := r.URL.Query().Get("url")
		if url == "" { http.Error(w, "url required", 400); return }
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": pr.HTTP(url)})
	})

	log.Printf("rdkprobe listening on %s", listen)
	log.Fatal(http.ListenAndServe(listen, mux))
}
