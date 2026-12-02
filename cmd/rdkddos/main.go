package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"

	"rdkflow/internal/ddos/engine"
	"rdkflow/internal/ddos/telemetry"
)

func main() {
	listen := ":9506"
	if v := os.Getenv("RDKDDOS_ADDR"); v != "" {
		listen = v
	}

	eng := engine.New()
	eng.Start()

	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"ok":true,"service":"rdkddos","running":"` + strBool(eng.IsRunning()) + `"}`))
	})
	mux.HandleFunc("/api/v1/ddos/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"ok":      true,
			"running": eng.IsRunning(),
			"stats":   eng.Stats(),
			"metrics": telemetry.Snapshot(),
		})
	})
	mux.HandleFunc("/api/v1/ddos/detections", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"ok":         true,
		"detections": eng.Detections(),
		})
	})
	mux.HandleFunc("/api/v1/ddos/incidents", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"ok":        true,
		"incidents": eng.Incidents(),
		})
	})

	log.Printf("rdkddos listening on %s", listen)
	log.Fatal(http.ListenAndServe(listen, mux))
}

func strBool(b bool) string {
	if b {
		return "true"
	}
	return "false"
}
