package api

import (
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"strings"

	"rdkflow/internal/ddos/detection"
	ddosengine "rdkflow/internal/ddos/engine"
	"rdkflow/internal/ddos/telemetry"
	"rdkflow/internal/model"
)

type Handlers struct {
	eng *ddosengine.Engine
}

func NewHandlers(eng *ddosengine.Engine) *Handlers {
	return &Handlers{eng: eng}
}

func (h *Handlers) Register(mux *http.ServeMux) {
	mux.HandleFunc("/api/v1/ddos/status", h.status)
	mux.HandleFunc("/api/v1/ddos/overview", h.overview)
	mux.HandleFunc("/api/v1/ddos/detections", h.detections)
	mux.HandleFunc("/api/v1/ddos/incidents", h.incidents)
	mux.HandleFunc("/api/v1/ddos/incidents/", h.incidentByID)
	mux.HandleFunc("/api/v1/ddos/analytics", h.analytics)
	mux.HandleFunc("/api/v1/ddos/policies", h.policies)
}

func (h *Handlers) status(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"ok":        true,
		"running":   h.eng.IsRunning(),
		"stats":     h.eng.Stats(),
		"metrics":   telemetry.Snapshot(),
	})
}

func (h *Handlers) overview(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	active := h.eng.Incidents()
	json.NewEncoder(w).Encode(map[string]interface{}{
		"ok":                  true,
		"running":             h.eng.IsRunning(),
		"active_incidents":    len(active),
		"total_detections":    len(h.eng.Detections()),
		"incidents":           active,
		"recent_detections":   recentDetections(h.eng.Detections(), 10),
	})
}

func (h *Handlers) detections(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	limit := 50
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			limit = n
		}
	}
	dets := h.eng.Detections()
	if limit > 0 && len(dets) > limit {
		dets = dets[:limit]
	}
	json.NewEncoder(w).Encode(map[string]interface{}{
		"ok":       true,
		"count":    len(dets),
		"detections": dets,
	})
}

func (h *Handlers) incidents(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	activeOnly := r.URL.Query().Get("active") == "true"
	var incs []model.Incident
	if activeOnly {
		for _, inc := range h.eng.Incidents() {
			if !inc.Resolved {
				incs = append(incs, inc)
			}
		}
	} else {
		incs = h.eng.Incidents()
	}
	json.NewEncoder(w).Encode(map[string]interface{}{
		"ok":       true,
		"count":    len(incs),
		"incidents": incs,
	})
}

func (h *Handlers) incidentByID(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	id := strings.TrimPrefix(r.URL.Path, "/api/v1/ddos/incidents/")
	for _, inc := range h.eng.Incidents() {
		if inc.ID == id {
			json.NewEncoder(w).Encode(map[string]interface{}{
				"ok":      true,
				"incident": inc,
			})
			return
		}
	}
	w.WriteHeader(404)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"ok":    false,
		"error": "incident not found",
	})
}

func (h *Handlers) analytics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	dets := h.eng.Detections()
	typeStats := map[string]int{}
	sevStats := map[string]int{}
	for _, d := range dets {
		typeStats[d.Type]++
		sevStats[d.Severity]++
	}
	json.NewEncoder(w).Encode(map[string]interface{}{
		"ok":             true,
		"type_distribution": typeStats,
		"severity_distribution": sevStats,
		"total":          len(dets),
	})
}

func (h *Handlers) policies(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"ok":      true,
		"policies": []interface{}{},
	})
}

func recentDetections(dets []detection.Detection, n int) []detection.Detection {
	if len(dets) <= n {
		return dets
	}
	return dets[len(dets)-n:]
}

var _ = log.Printf
