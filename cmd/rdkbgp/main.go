package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"

	"rdkflow/internal/bgp"
)

var mgr = bgp.New()

func main() {
	listen := ":9504"
	if v := os.Getenv("RDKBGP_ADDR"); v != "" { listen = v }

	peersEnv := os.Getenv("RDKBGP_PEERS")
	if peersEnv != "" {
		for _, part := range strings.Split(peersEnv, ",") {
			part = strings.TrimSpace(part)
			if part == "" { continue }
			fields := strings.Split(part, ":")
			ip := fields[0]
			var localASN, peerASN uint32 = 65000, 65000
			if len(fields) >= 2 { if v, err := strconv.ParseUint(fields[1], 10, 32); err == nil { localASN = uint32(v) } }
			if len(fields) >= 3 { if v, err := strconv.ParseUint(fields[2], 10, 32); err == nil { peerASN = uint32(v) } }
			mgr.AddPeer(ip, localASN, peerASN)
			log.Printf("rdkbgp configured peer %s (local ASN %d, peer ASN %d)", ip, localASN, peerASN)
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"ok":true,"service":"rdkbgp"}`))
	})
	mux.HandleFunc("/api/bgp/peers", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"ok": true, "peers": mgr.List(), "established": mgr.EstablishedCount()})
	})
	mux.HandleFunc("/api/bgp/peer", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost { http.Error(w, "method", 405); return }
		var req struct{ IP string `json:"ip"`; LocalASN uint32 `json:"local_asn"`; PeerASN uint32 `json:"peer_asn"` }
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil { http.Error(w, err.Error(), 400); return }
		if req.IP == "" { http.Error(w, "ip required", 400); return }
		if req.LocalASN == 0 { req.LocalASN = 65000 }
		if req.PeerASN == 0 { req.PeerASN = 65000 }
		mgr.AddPeer(req.IP, req.LocalASN, req.PeerASN)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"ok": true})
	})
	mux.HandleFunc("/api/bgp/stats", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"ok": true, "peers": len(mgr.List()), "established": mgr.EstablishedCount()})
	})

	log.Printf("rdkbgp listening on %s", listen)
	log.Fatal(http.ListenAndServe(listen, mux))
}
