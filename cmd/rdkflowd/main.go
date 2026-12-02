package main

import (
	"embed"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/nats-io/nats.go"
	"rdkflow/internal/alert"
	"rdkflow/internal/auth"
	"rdkflow/internal/ddos"
	ddosengine "rdkflow/internal/ddos/engine"
	"rdkflow/internal/ddos/telemetry"
	"rdkflow/internal/model"
	"rdkflow/internal/ddos/detection"
	"rdkflow/internal/rbac"
	"rdkflow/internal/rdkldap"
	"rdkflow/internal/storage"
	"rdkflow/internal/store"
)

//go:embed web/templates/*.html
var templateFS embed.FS

var (
	st      = store.New()
	nc      *nats.Conn
	chSink  *storage.ClickHouseSink
	ale     = alert.New()
	ddosEng = ddos.New()
	ddosV1  = ddosengine.New()
	tpl     *template.Template
	rbacMgr = rbac.New()
)

func strconvIface(v any) string {
	switch x := v.(type) {
	case float64: return strconv.FormatFloat(x, 'f', 0, 64)
	case int: return strconv.Itoa(x)
	case int64: return strconv.FormatInt(x, 10)
	default: return "0"
	}
}

func itoaU16(v uint16) string {
	if v == 0 { return "0" }
	var b []byte
	for v > 0 { b = append([]byte{byte('0' + v%10)}, b...); v /= 10 }
	return string(b)
}

func itoaU64(v uint64) string {
	if v == 0 { return "0" }
	var b []byte
	for v > 0 { b = append([]byte{byte('0' + v%10)}, b...); v /= 10 }
	return string(b)
}

func publish(subject string, v any) {
	if nc == nil { return }
	b, err := json.Marshal(v)
	if err == nil { _ = nc.Publish(subject, b) }
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func isLocal(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil { host = r.RemoteAddr }
	return host == "127.0.0.1" || host == "::1"
}

func requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/ingest/") && isLocal(r) { next(w, r); return }
		if r.URL.Path == "/api/health" { next(w, r); return }
		if _, ok := auth.FromRequest(r); ok { next(w, r); return }
		if strings.HasPrefix(r.URL.Path, "/api/") { http.Error(w, "unauthorized", 401); return }
		http.Redirect(w, r, "/login", http.StatusFound)
	}
}

func requirePerm(p rbac.Permission) func(http.HandlerFunc) http.HandlerFunc {
	return func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			sess, ok := auth.FromRequest(r)
			if !ok { http.Error(w, "unauthorized", 401); return }
			u := &rbac.User{Username: sess.Username, Name: sess.Name, Role: sess.Role}
			if !rbacMgr.HasPerm(u, p) { http.Error(w, "forbidden", 403); return }
			next(w, r)
		}
	}
}

func render(w http.ResponseWriter, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := tpl.ExecuteTemplate(w, name, data); err != nil {
		log.Printf("template %s: %v", name, err)
		http.Error(w, "template error", 500)
	}
}

func pageData(r *http.Request, title string) map[string]any {
	sess, _ := auth.FromRequest(r)
	user := map[string]any{"Username": "?", "Name": "?", "Role": rbac.RoleReadOnly}
	if sess != nil {
		user["Username"] = sess.Username
		user["Name"] = sess.Name
		user["Role"] = sess.Role
	}
	nav := []struct {
		URL, Label, Icon string
		Active           bool
		Perm             rbac.Permission
	}{
		{"/overview", "Visão geral", "mdi:chart-sankey", r.URL.Path == "/overview", rbac.PermViewDashboard},
		{"/flows", "Flows", "mdi:swap-horizontal", r.URL.Path == "/flows", rbac.PermViewFlows},
		{"/snmp", "SNMP", "mdi:access-point-network", r.URL.Path == "/snmp", rbac.PermViewSNMP},
		{"/alerts", "Alertas", "mdi:bell-outline", r.URL.Path == "/alerts", rbac.PermViewAlerts},
		{"/explorer", "Data Explorer", "mdi:magnify", r.URL.Path == "/explorer", rbac.PermViewFlows},
		{"/probes", "Probes", "mdi:ping", r.URL.Path == "/probes", rbac.PermViewProbes},
		{"/bgp", "BGP", "mdi:transfer", r.URL.Path == "/bgp", rbac.PermViewBGP},
		{"/conversations", "Conversations", "mdi:exchange", r.URL.Path == "/conversations", rbac.PermViewFlows},
		{"/applications", "Applications", "mdi:application", r.URL.Path == "/applications", rbac.PermViewFlows},
		{"/exporters", "Exporters", "mdi:server-network", r.URL.Path == "/exporters", rbac.PermViewSNMP},
		{"/devices", "Devices", "mdi:router", r.URL.Path == "/devices", rbac.PermViewSNMP},
		{"/trafficmatrix", "Traffic Matrix", "mdi:chart-matrix", r.URL.Path == "/trafficmatrix", rbac.PermViewFlows},
		{"/ddos-overview", "DDoS Overview", "mdi:shield-alert", r.URL.Path == "/ddos-overview", rbac.PermViewDDoS},
		{"/ddos-live-detection", "Live Detection", "mdi:heart-pulse", r.URL.Path == "/ddos-live-detection", rbac.PermViewDDoS},
		{"/ddos-active-incidents", "Active Incidents", "mdi:alert-circle", r.URL.Path == "/ddos-active-incidents", rbac.PermViewDDoS},
		{"/ddos-attack-analysis", "Attack Analysis", "mdi:chart-timeline-variant", r.URL.Path == "/ddos-attack-analysis", rbac.PermViewDDoS},
		{"/ddos-source-intelligence", "Source Intelligence", "mdi:account-multiple", r.URL.Path == "/ddos-source-intelligence", rbac.PermViewDDoS},
		{"/ddos-target-analysis", "Target Analysis", "mdi:target", r.URL.Path == "/ddos-target-analysis", rbac.PermViewDDoS},
		{"/ddos-traffic-anomalies", "Traffic Anomalies", "mdi:chart-line", r.URL.Path == "/ddos-traffic-anomalies", rbac.PermViewDDoS},
		{"/ddos-mitigation-center", "Mitigation Center", "mdi:shield-check", r.URL.Path == "/ddos-mitigation-center", rbac.PermViewDDoS},
		{"/ddos-detection-policies", "Detection Policies", "mdi:cog", r.URL.Path == "/ddos-detection-policies", rbac.PermViewDDoS},
		{"/ddos-incident-history", "Incident History", "mdi:history", r.URL.Path == "/ddos-incident-history", rbac.PermViewDDoS},
		{"/users", "Usuários", "mdi:account-cog", r.URL.Path == "/users", rbac.PermAdmin},
	}
	filtered := []struct {
		URL, Label, Icon string
		Active           bool
	}{}
	for _, item := range nav {
		if item.Perm == "" || rbacMgr.HasPerm(&rbac.User{Role: sess.Role}, item.Perm) {
			filtered = append(filtered, struct {
				URL, Label, Icon string
				Active           bool
			}{item.URL, item.Label, item.Icon, item.Active})
		}
	}
	return map[string]any{
		"Title":     title,
		"User":      user,
		"NavItems":  filtered,
		"IsAdmin":   sess != nil && sess.Role == rbac.RoleAdmin,
	}
}

func loadTemplates() error {
	tpl = template.New("").Funcs(template.FuncMap{})
	_, err := tpl.ParseFS(templateFS, "web/templates/*.html")
	return err
}

func main() {
	rbac.AuthFromRequest = func(r *http.Request) (*rbac.Session, bool) {
		s, ok := auth.FromRequest(r)
		if !ok { return nil, false }
		return &rbac.Session{Username: s.Username, Name: s.Name, Role: s.Role}, true
	}
	if err := loadTemplates(); err != nil {
		log.Fatalf("load templates: %v", err)
	}

	addr := ":9292"
	if v := os.Getenv("RDKFLOW_ADDR"); v != "" { addr = v }
	if nurl := os.Getenv("RDK_NATS_URL"); nurl != "" {
		var err error
		nc, err = nats.Connect(nurl, nats.Name("rdkflowd"))
		if err != nil { log.Printf("nats connect error: %v", err) } else { log.Printf("nats connected: %s", nurl) }
	}
	if chURL := os.Getenv("RDK_CLICKHOUSE_URL"); chURL != "" {
		chSink = storage.NewClickHouse(chURL, os.Getenv("RDK_CLICKHOUSE_TABLE"))
		if err := chSink.EnsureSchema(); err != nil {
			log.Printf("clickhouse schema warning: %v", err)
		} else {
			log.Printf("clickhouse schema ensured: %s", chSink.TableName())
		}
		log.Printf("clickhouse sink enabled: %s", chURL)
	}
	ldapCfg := rdkldap.ConfigFromEnv()
	if ldapCfg.Enabled() { log.Printf("rdkldap enabled: %s", ldapCfg.URL) } else { log.Printf("rdkldap not configured; set RDK_LDAP_URL and RDK_LDAP_BASE_DN") }
	ale.AddRule(alert.Rule{Name: "High bandwidth", Kind: "bandwidth", Field: "bps", Operator: "gt", Threshold: 100000000, For: 30 * time.Second, Severity: "critical"})
	ale.AddRule(alert.Rule{Name: "Low snmp", Kind: "bandwidth", Field: "bps", Operator: "lt", Threshold: 1000, For: 60 * time.Second, Severity: "warning"})
	ale.SetEmit(func(a alert.Alert) { log.Printf("ALERT EMIT %s %s value=%v", a.Severity, a.RuleName, a.Value) })
	if wh := os.Getenv("RDK_ALERT_WEBHOOK_URL"); wh != "" {
		ale.SetWebhook(wh)
		log.Printf("alert webhook enabled: %s", wh)
	}
	if smtpHost := os.Getenv("RDK_ALERT_SMTP_HOST"); smtpHost != "" {
		ale.SetSMTP(
			smtpHost,
			os.Getenv("RDK_ALERT_SMTP_PORT"),
			os.Getenv("RDK_ALERT_SMTP_USER"),
			os.Getenv("RDK_ALERT_SMTP_PASS"),
			os.Getenv("RDK_ALERT_SMTP_FROM"),
			os.Getenv("RDK_ALERT_SMTP_TO"),
		)
		log.Printf("alert SMTP enabled: %s", smtpHost)
	}

	ddosV1.Start()
	log.Printf("ddos engine started")

	mux := http.NewServeMux()

	// Auth
	mux.HandleFunc("/login", loginHandler)
	mux.HandleFunc("/logout", func(w http.ResponseWriter, r *http.Request) { auth.ClearCookie(w); http.Redirect(w, r, "/login", http.StatusFound) })

	// React SPA root - serve React app for client-side routing
// All other routes (/overview, /flows, etc.) are registered above and take precedence
mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
	http.ServeFile(w, r, "/opt/rdk/frontend/public/index.html")
})

// Shell + pages
	mux.HandleFunc("/overview", requireAuth(renderPage("overview", "Visão geral", rbac.PermViewDashboard)))
	mux.HandleFunc("/flows", requireAuth(renderPage("flows", "Flows", rbac.PermViewFlows)))
	mux.HandleFunc("/snmp", requireAuth(renderPage("snmp", "SNMP", rbac.PermViewSNMP)))
	mux.HandleFunc("/alerts", requireAuth(renderPage("alerts", "Alertas", rbac.PermViewAlerts)))
	mux.HandleFunc("/explorer", requireAuth(renderPage("explorer", "Data Explorer", rbac.PermViewFlows)))
	mux.HandleFunc("/probes", requireAuth(renderPage("probes", "Probes", rbac.PermViewProbes)))
	mux.HandleFunc("/bgp", requireAuth(renderPage("bgp", "BGP", rbac.PermViewBGP)))
	mux.HandleFunc("/conversations", requireAuth(renderPage("conversations", "Conversations", rbac.PermViewFlows)))
	mux.HandleFunc("/applications", requireAuth(renderPage("applications", "Applications", rbac.PermViewFlows)))
	mux.HandleFunc("/exporters", requireAuth(renderPage("exporters", "Exporters", rbac.PermViewSNMP)))
	mux.HandleFunc("/devices", requireAuth(renderPage("devices", "Devices", rbac.PermViewSNMP)))
	mux.HandleFunc("/trafficmatrix", requireAuth(renderPage("trafficmatrix", "Traffic Matrix", rbac.PermViewFlows)))
	mux.HandleFunc("/ddos-overview", requireAuth(renderPage("ddos-overview", "DDoS Overview", rbac.PermViewAlerts)))
	mux.HandleFunc("/ddos-live-detection", requireAuth(renderPage("ddos-live-detection", "Live Detection", rbac.PermViewAlerts)))
	mux.HandleFunc("/ddos-active-incidents", requireAuth(renderPage("ddos-active-incidents", "Active Incidents", rbac.PermViewAlerts)))
	mux.HandleFunc("/ddos-attack-analysis", requireAuth(renderPage("ddos-attack-analysis", "Attack Analysis", rbac.PermViewAlerts)))
	mux.HandleFunc("/ddos-source-intelligence", requireAuth(renderPage("ddos-source-intelligence", "Source Intelligence", rbac.PermViewAlerts)))
	mux.HandleFunc("/ddos-target-analysis", requireAuth(renderPage("ddos-target-analysis", "Target Analysis", rbac.PermViewAlerts)))
	mux.HandleFunc("/ddos-traffic-anomalies", requireAuth(renderPage("ddos-traffic-anomalies", "Traffic Anomalies", rbac.PermViewAlerts)))
	mux.HandleFunc("/ddos-mitigation-center", requireAuth(renderPage("ddos-mitigation-center", "Mitigation Center", rbac.PermViewAlerts)))
	mux.HandleFunc("/ddos-detection-policies", requireAuth(renderPage("ddos-detection-policies", "Detection Policies", rbac.PermViewAlerts)))
	mux.HandleFunc("/ddos-incident-history", requireAuth(renderPage("ddos-incident-history", "Incident History", rbac.PermViewAlerts)))
	mux.HandleFunc("/users", requireAuth(requirePerm(rbac.PermAdmin)(renderPage("users", "Usuários", rbac.PermAdmin))))
	
	// HTMX partials
	mux.HandleFunc("/partial/overview", requireAuth(func(w http.ResponseWriter, r *http.Request) { render(w, "overview", nil) }))
	mux.HandleFunc("/partial/flows", requireAuth(func(w http.ResponseWriter, r *http.Request) { render(w, "flows", nil) }))
	mux.HandleFunc("/partial/snmp", requireAuth(func(w http.ResponseWriter, r *http.Request) { render(w, "snmp", nil) }))
	mux.HandleFunc("/partial/alerts", requireAuth(func(w http.ResponseWriter, r *http.Request) { render(w, "alerts", nil) }))
	mux.HandleFunc("/partial/explorer", requireAuth(func(w http.ResponseWriter, r *http.Request) { render(w, "explorer", nil) }))
	mux.HandleFunc("/partial/probes", requireAuth(func(w http.ResponseWriter, r *http.Request) { render(w, "probes", nil) }))
	mux.HandleFunc("/partial/bgp", requireAuth(func(w http.ResponseWriter, r *http.Request) { render(w, "bgp", nil) }))
	mux.HandleFunc("/partial/conversations", requireAuth(func(w http.ResponseWriter, r *http.Request) { render(w, "conversations", nil) }))
	mux.HandleFunc("/partial/applications", requireAuth(func(w http.ResponseWriter, r *http.Request) { render(w, "applications", nil) }))
	mux.HandleFunc("/partial/exporters", requireAuth(func(w http.ResponseWriter, r *http.Request) { render(w, "exporters", nil) }))
	mux.HandleFunc("/partial/devices", requireAuth(func(w http.ResponseWriter, r *http.Request) { render(w, "devices", nil) }))
	mux.HandleFunc("/partial/trafficmatrix", requireAuth(func(w http.ResponseWriter, r *http.Request) { render(w, "trafficmatrix", nil) }))
	mux.HandleFunc("/partial/ddos-overview", requireAuth(func(w http.ResponseWriter, r *http.Request) { render(w, "ddos-overview", nil) }))
	mux.HandleFunc("/partial/ddos-live-detection", requireAuth(func(w http.ResponseWriter, r *http.Request) { render(w, "ddos-live-detection", nil) }))
	mux.HandleFunc("/partial/ddos-active-incidents", requireAuth(func(w http.ResponseWriter, r *http.Request) { render(w, "ddos-active-incidents", nil) }))
	mux.HandleFunc("/partial/ddos-attack-analysis", requireAuth(func(w http.ResponseWriter, r *http.Request) { render(w, "ddos-attack-analysis", nil) }))
	mux.HandleFunc("/partial/ddos-source-intelligence", requireAuth(func(w http.ResponseWriter, r *http.Request) { render(w, "ddos-source-intelligence", nil) }))
	mux.HandleFunc("/partial/ddos-target-analysis", requireAuth(func(w http.ResponseWriter, r *http.Request) { render(w, "ddos-target-analysis", nil) }))
	mux.HandleFunc("/partial/ddos-traffic-anomalies", requireAuth(func(w http.ResponseWriter, r *http.Request) { render(w, "ddos-traffic-anomalies", nil) }))
	mux.HandleFunc("/partial/ddos-mitigation-center", requireAuth(func(w http.ResponseWriter, r *http.Request) { render(w, "ddos-mitigation-center", nil) }))
	mux.HandleFunc("/partial/ddos-detection-policies", requireAuth(func(w http.ResponseWriter, r *http.Request) { render(w, "ddos-detection-policies", nil) }))
	mux.HandleFunc("/partial/ddos-incident-history", requireAuth(func(w http.ResponseWriter, r *http.Request) { render(w, "ddos-incident-history", nil) }))

	// Metrics / health / version
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		stt := st.Stats()
		var b strings.Builder
		b.WriteString("# HELP rdkflow_flows_total Total flows\n# TYPE rdkflow_flows_total counter\nrdkflow_flows_total " + strconvIface(stt["flows"]) + "\n")
		b.WriteString("# HELP rdkflow_snmp_total Total snmp metrics\n# TYPE rdkflow_snmp_total counter\nrdkflow_snmp_total " + strconvIface(stt["snmp"]) + "\n")
		b.WriteString("# HELP rdkflow_alerts_active Active alerts\n# TYPE rdkflow_alerts_active gauge\nrdkflow_alerts_active " + strconvIface(len(ale.Active())) + "\n")
		b.WriteString("# HELP rdkflow_ddos_detections_total Total DDoS detections\n# TYPE rdkflow_ddos_detections_total counter\nrdkflow_ddos_detections_total " + strconvIface(len(ddosEng.List())) + "\n")
		b.WriteString("# HELP rdkflow_probes_total Total probe results\n# TYPE rdkflow_probes_total counter\nrdkflow_probes_total " + strconvIface(len(st.Probes(0))) + "\n")
		w.Write([]byte(b.String()))
	})
	mux.HandleFunc("/ready", func(w http.ResponseWriter, r *http.Request) {
		deps := map[string]string{}
		// Check rdkipfixd stats
		if resp, err := http.Get(os.Getenv("RDKIPFIX_STATS_URL")); err == nil { resp.Body.Close(); deps["rdkipfixd"] = "up" } else { deps["rdkipfixd"] = "down" }
		if resp, err := http.Get(os.Getenv("RDKBGP_STATS_URL")); err == nil { resp.Body.Close(); deps["rdkbgp"] = "up" } else { deps["rdkbgp"] = "down" }
		allUp := true
		for _, v := range deps { if v != "up" { allUp = false } }
		writeJSON(w, map[string]any{"ok": allUp, "service": "rdkflowd", "ready": allUp, "dependencies": deps})
	})
	mux.HandleFunc("/version", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, map[string]any{"ok": true, "version": "0.7.0", "service": "rdkflowd"}) })

	// API
	mux.HandleFunc("/api/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"ok": true, "service": "rdkflowd", "ts": time.Now().UTC()})
	})
	mux.HandleFunc("/api/session", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		sess, _ := auth.FromRequest(r)
		writeJSON(w, map[string]any{"ok": true, "session": sess})
	}))
	mux.HandleFunc("/api/stats", requireAuth(func(w http.ResponseWriter, r *http.Request) { writeJSON(w, map[string]any{"ok": true, "stats": st.Stats()}) }))
	mux.HandleFunc("/api/aggregate", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("limit")); if n == 0 { n = 10 }
		writeJSON(w, map[string]any{"ok": true, "aggregate": st.Aggregate(n)})
	}))
	mux.HandleFunc("/api/exporters", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		url := os.Getenv("RDKIPFIX_STATS_URL")
		if url == "" { url = "http://127.0.0.1:9502/api/exporters" }
		resp, err := http.Get(url)
		if err != nil { writeJSON(w, map[string]any{"ok": false, "error": err.Error()}); return }
		defer resp.Body.Close()
		w.Header().Set("Content-Type", "application/json")
		ioCopy(w, resp.Body)
	}))
	mux.HandleFunc("/api/flows", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit")); if limit == 0 { limit = 100 }
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset")); if offset < 0 { offset = 0 }
		minutes, _ := strconv.Atoi(r.URL.Query().Get("minutes")); if minutes == 0 { minutes = 0 }
		if r.URL.Query().Get("format") == "csv" {
			w.Header().Set("Content-Type", "text/csv")
			w.Header().Set("Content-Disposition", "attachment; filename=rdkflow-flows.csv")
			w.Write([]byte("timestamp,src_addr,src_port,dst_addr,dst_port,proto,bytes,packets,exporter,protocol\n"))
			for _, f := range st.Flows(limit, offset) {
				w.Write([]byte(f.Timestamp.Format(time.RFC3339)+","+f.SrcAddr+","+itoaU16(f.SrcPort)+","+f.DstAddr+","+itoaU16(f.DstPort)+","+itoaU16(uint16(f.Proto))+","+itoaU64(f.Bytes)+","+itoaU64(f.Packets)+","+f.Exporter+","+f.Protocol+"\n"))
			}
			return
		}
		var flows []model.Flow
		if minutes > 0 {
			flows = st.FlowsByTime(minutes, limit, offset)
		} else {
			flows = st.Flows(limit, offset)
		}
		writeJSON(w, map[string]any{"ok": true, "flows": flows, "count": st.FlowsCount(), "limit": limit, "offset": offset})
	}))
	mux.HandleFunc("/api/snmp", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit")); if limit == 0 { limit = 100 }
		minutes, _ := strconv.Atoi(r.URL.Query().Get("minutes")); if minutes == 0 { minutes = 0 }
		var snmp []model.SNMPMetric
		if minutes > 0 {
			snmp = st.SNMPByTime(minutes, limit)
		} else {
			snmp = st.SNMP(limit)
		}
		if r.URL.Query().Get("format") == "csv" {
			w.Header().Set("Content-Type", "text/csv")
			w.Header().Set("Content-Disposition", "attachment; filename=rdkflow-snmp.csv")
			w.Write([]byte("timestamp,target,name,oid,value,unit\n"))
			for _, m := range snmp {
				w.Write([]byte(m.Timestamp.Format(time.RFC3339)+","+m.Target+","+m.Name+","+m.OID+","+strconv.FormatFloat(m.Value,'f',2,64)+","+m.Unit+"\n"))
			}
			return
		}
		writeJSON(w, map[string]any{"ok": true, "snmp": snmp})
	}))
	mux.HandleFunc("/api/alerts", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit")); if limit == 0 { limit = 100 }
		minutes, _ := strconv.Atoi(r.URL.Query().Get("minutes")); if minutes == 0 { minutes = 0 }
		var alerts []model.Alert
		if minutes > 0 {
			alerts = st.AlertsByTime(minutes, limit)
		} else {
			alerts = st.Alerts(limit)
		}
		if r.URL.Query().Get("format") == "csv" {
			w.Header().Set("Content-Type", "text/csv")
			w.Header().Set("Content-Disposition", "attachment; filename=rdkflow-alerts.csv")
			w.Write([]byte("timestamp,severity,rule_name,message,value,threshold,source,resolved\n"))
			for _, a := range alerts {
				w.Write([]byte(a.Timestamp.Format(time.RFC3339)+","+a.Severity+","+a.RuleName+","+a.Message+","+strconv.FormatFloat(a.Value,'f',2,64)+","+strconv.FormatFloat(a.Threshold,'f',2,64)+","+a.Source+","+strconv.FormatBool(a.Resolved)+"\n"))
			}
			return
		}
		writeJSON(w, map[string]any{"ok": true, "alerts": alerts})
	}))
	mux.HandleFunc("/api/alerts/{id}/ack", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !st.ResolveAlert(id) { http.Error(w, "not found", 404); return }
		writeJSON(w, map[string]any{"ok": true, "id": id, "resolved": true})
	}))
	mux.HandleFunc("/api/probes", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit")); if limit == 0 { limit = 100 }
		minutes, _ := strconv.Atoi(r.URL.Query().Get("minutes")); if minutes == 0 { minutes = 0 }
		var probes []model.ProbeResult
		if minutes > 0 {
			probes = st.ProbesByTime(minutes, limit)
		} else {
			probes = st.Probes(limit)
		}
		writeJSON(w, map[string]any{"ok": true, "probes": probes})
	}))
	mux.HandleFunc("/api/alerts-active", requireAuth(func(w http.ResponseWriter, r *http.Request) { writeJSON(w, map[string]any{"ok": true, "alerts": ale.Active()}) }))
	mux.HandleFunc("/api/alert-rules", requireAuth(func(w http.ResponseWriter, r *http.Request) { writeJSON(w, map[string]any{"ok": true, "rules": ale.Rules()}) }))
	mux.HandleFunc("/api/ddos/detections", requireAuth(func(w http.ResponseWriter, r *http.Request) { writeJSON(w, map[string]any{"ok": true, "detections": ddosEng.List()}) }))
	mux.HandleFunc("/api/v1/ddos/status", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"ok": true, "running": ddosV1.IsRunning(), "stats": ddosV1.Stats(), "metrics": ddosTelemetry()})
	}))
	mux.HandleFunc("/api/v1/ddos/overview", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		incs := ddosV1.Incidents()
		var active []model.Incident
		for _, inc := range incs {
			if !inc.Resolved { active = append(active, inc) }
		}
		writeJSON(w, map[string]any{"ok": true, "running": ddosV1.IsRunning(), "active_incidents": len(active), "total_detections": len(ddosV1.Detections()), "incidents": active, "recent_detections": recentDetections(ddosV1.Detections(), 10)})
	}))
	mux.HandleFunc("/api/v1/ddos/detections", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"ok": true, "detections": ddosV1.Detections()})
	}))
	mux.HandleFunc("/api/v1/ddos/incidents", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"ok": true, "incidents": ddosV1.Incidents()})
	}))
	mux.HandleFunc("/api/backup", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet { http.Error(w, "method", 405); return }
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", "attachment; filename=rdkflow-backup.json")
		backup := map[string]any{
			"exported_at": time.Now().UTC().Format(time.RFC3339),
			"flows":       st.Flows(100000, 0),
			"snmp":        st.SNMP(100000),
			"alerts":      st.Alerts(100000),
			"probes":      st.Probes(100000),
			"stats":       st.Stats(),
		}
		json.NewEncoder(w).Encode(backup)
	}))
	mux.HandleFunc("/api/timeseries", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		m, _ := strconv.Atoi(r.URL.Query().Get("minutes")); if m == 0 { m = 60 }
		writeJSON(w, map[string]any{"ok": true, "timeseries": st.TimeSeries(m)})
	}))
	mux.HandleFunc("/api/toptalkers", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("limit")); if n == 0 { n = 10 }
		m, _ := strconv.Atoi(r.URL.Query().Get("minutes")); if m == 0 { m = 60 }
		writeJSON(w, map[string]any{"ok": true, "toptalkers": st.TopTalkers(n, m)})
	}))
	mux.HandleFunc("/api/conversations", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("limit")); if n == 0 { n = 10 }
		m, _ := strconv.Atoi(r.URL.Query().Get("minutes")); if m == 0 { m = 60 }
		res := st.Conversations(n, m)
		if r.URL.Query().Get("format") == "csv" {
			w.Header().Set("Content-Type", "text/csv")
			w.Header().Set("Content-Disposition", "attachment; filename=rdkflow-conversations.csv")
			w.Write([]byte("source,destination,bytes,packets,flows,avg_pkt_size\n"))
			conv := res["conversations"].([]any)
			for _, c := range conv {
				cc := c.(map[string]any)
				key := cc["Key"].(string)
				parts := strings.Split(key, " -> ")
				src := parts[0]
				dst := parts[1]
				bytes := cc["Bytes"].(uint64)
				packets := cc["Packets"].(uint64)
				flows := cc["Flows"].(uint64)
				avg := uint64(0)
				if flows > 0 { avg = bytes / flows }
				w.Write([]byte(src+","+dst+","+itoaU64(bytes)+","+itoaU64(packets)+","+itoaU64(flows)+","+itoaU64(avg)+"\n"))
			}
			return
		}
		writeJSON(w, map[string]any{"ok": true, "conversations": res})
	}))
	mux.HandleFunc("/api/applications", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("limit")); if n == 0 { n = 10 }
		m, _ := strconv.Atoi(r.URL.Query().Get("minutes")); if m == 0 { m = 60 }
		res := st.TopApplications(n, m)
		if r.URL.Query().Get("format") == "csv" {
			w.Header().Set("Content-Type", "text/csv")
			w.Header().Set("Content-Disposition", "attachment; filename=rdkflow-applications.csv")
			w.Write([]byte("application,bytes,packets,flows\n"))
			apps := res["applications"].([]any)
			for _, a := range apps {
				aa := a.(map[string]any)
				w.Write([]byte(aa["Key"].(string)+","+itoaU64(aa["Bytes"].(uint64))+","+itoaU64(aa["Packets"].(uint64))+","+itoaU64(aa["Flows"].(uint64))+"\n"))
			}
			return
		}
		writeJSON(w, map[string]any{"ok": true, "applications": res})
	}))
	mux.HandleFunc("/api/explore", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		groupBy := r.URL.Query().Get("groupBy")
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit")); if limit == 0 { limit = 20 }
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset")); if offset < 0 { offset = 0 }
		minutes, _ := strconv.Atoi(r.URL.Query().Get("minutes")); if minutes == 0 { minutes = 60 }
		res := st.Explore(q, groupBy, limit, offset, minutes)
		if r.URL.Query().Get("format") == "csv" {
			w.Header().Set("Content-Type", "text/csv")
			w.Header().Set("Content-Disposition", "attachment; filename=rdkflow-explore.csv")
			w.Write([]byte("group,bytes,packets,flows\n"))
			groups, _ := res["groups"].([]map[string]any)
			for _, g := range groups {
				w.Write([]byte(g["Key"].(string) + "," + itoaU64(g["Bytes"].(uint64)) + "," + itoaU64(g["Packets"].(uint64)) + "," + itoaU64(g["Flows"].(uint64)) + "\n"))
			}
			return
		}
		writeJSON(w, map[string]any{"ok": true, "query": q, "groupBy": groupBy, "result": res})
	}))
	mux.HandleFunc("/api/users", requireAuth(requirePerm(rbac.PermAdmin)(usersHandler)))
	mux.HandleFunc("/api/bgp/peers", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		url := os.Getenv("RDKBGP_STATS_URL")
		if url == "" { url = "http://127.0.0.1:9504/api/bgp/peers" }
		resp, err := http.Get(url)
		if err != nil { writeJSON(w, map[string]any{"ok": false, "error": err.Error()}); return }
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if r.URL.Query().Get("format") == "csv" {
			w.Header().Set("Content-Type", "text/csv")
			w.Header().Set("Content-Disposition", "attachment; filename=rdkflow-bgp-peers.csv")
			w.Write([]byte("ip,local_asn,peer_asn,state,prefixes,last_error\n"))
			var result struct {
				OK     bool   `json:"ok"`
				Peers  []any  `json:"peers"`
				Established int `json:"established"`
			}
			if err := json.Unmarshal(body, &result); err == nil {
				for _, p := range result.Peers {
					pp := p.(map[string]any)
					w.Write([]byte(pp["ip"].(string)+","+itoaU64(uint64(pp["local_asn"].(float64)))+","+itoaU64(uint64(pp["asn"].(float64)))+","+pp["state"].(string)+","+itoaU64(uint64(pp["prefixes"].(float64)))+","+pp["last_error"].(string)+"\n"))
				}
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(body)
	}))
	mux.HandleFunc("/api/bgp/stats", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		url := os.Getenv("RDKBGP_STATS_URL")
		if url == "" { url = "http://127.0.0.1:9504/api/bgp/stats" }
		resp, err := http.Get(url)
		if err != nil { writeJSON(w, map[string]any{"ok": false, "error": err.Error()}); return }
		defer resp.Body.Close()
		w.Header().Set("Content-Type", "application/json")
		io.Copy(w, resp.Body)
	}))
	mux.HandleFunc("/api/probe/{kind}", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		kind := r.PathValue("kind")
		target := r.URL.Query().Get("target")
		port := r.URL.Query().Get("port")
		url := r.URL.Query().Get("url")
		probeURL := "http://127.0.0.1:9503/api/probe/" + kind
		if target != "" { probeURL += "?target=" + target }
		sep := "&"
		if !strings.Contains(probeURL, "?") { sep = "?" }
		if port != "" { probeURL += sep + "port=" + port }
		if url != "" { probeURL += sep + "url=" + url }
		resp, err := http.Get(probeURL)
		if err != nil { writeJSON(w, map[string]any{"ok": false, "error": err.Error()}); return }
		defer resp.Body.Close()
		w.Header().Set("Content-Type", "application/json")
		io.Copy(w, resp.Body)
	}))
	mux.HandleFunc("/api/users/", requireAuth(requirePerm(rbac.PermAdmin)(userHandler)))
	mux.HandleFunc("/api/ingest/flow", requireAuth(ingestFlowHandler))
	mux.HandleFunc("/api/ingest/flows", requireAuth(ingestFlowsHandler))
	mux.HandleFunc("/api/ingest/snmp", requireAuth(ingestSNMPHandler))
	mux.HandleFunc("/api/ingest/alert", requireAuth(ingestAlertHandler))
	mux.HandleFunc("/api/ingest/probe", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost { http.Error(w, "method", 405); return }
		var p model.ProbeResult
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil { http.Error(w, err.Error(), 400); return }
		if p.ID == "" { p.ID = fmt.Sprintf("probe-%d", time.Now().UnixNano()) }
		if p.Timestamp.IsZero() { p.Timestamp = time.Now().UTC() }
		st.AddProbeResult(p); writeJSON(w, map[string]any{"ok": true})
	}))

	log.Printf("rdkflowd listening on %s", addr)
	log.Fatal(http.ListenAndServe(addr, mux))
}

func renderPage(tmpl, title string, perm rbac.Permission) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		d := pageData(r, title)
		d["ContentTemplate"] = tmpl
		render(w, "base", d)
	}
}

func loginHandler(w http.ResponseWriter, r *http.Request) {
	if _, ok := auth.FromRequest(r); ok { http.Redirect(w, r, "/overview", http.StatusFound); return }
	if r.Method == http.MethodGet {
		render(w, "login", nil)
		return
	}
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil { http.Error(w, "bad form", 400); return }
		user := strings.TrimSpace(r.FormValue("username"))
		pass := r.FormValue("password")
		ldapCfg := rdkldap.ConfigFromEnv()
		var name string
		var role rbac.Role = rbac.RoleReadOnly
		if ldapCfg.Enabled() {
			u, err := ldapCfg.Authenticate(user, pass)
			if err != nil {
				renderErr(w, "Authentication failed")
				return
			}
			name = u.Name
			// map LDAP groups to roles
			for _, g := range u.Groups {
				if strings.Contains(strings.ToLower(g), "admin") { role = rbac.RoleAdmin; break }
				if strings.Contains(strings.ToLower(g), "oper") { role = rbac.RoleOperator }
			}
		} else {
			adminUser := os.Getenv("RDK_ADMIN_USER"); if adminUser == "" { adminUser = "admin" }
			adminPass := os.Getenv("RDK_ADMIN_PASS"); if adminPass == "" { adminPass = "rdkflow" }
			if user != adminUser || pass != adminPass {
				renderErr(w, "Invalid credentials")
				return
			}
			name = user
			role = rbac.RoleAdmin
		}
		sess := auth.Session{Username: user, Name: name, Role: role, Expires: time.Now().Add(12 * time.Hour)}
		if err := auth.SetCookie(w, sess); err != nil { http.Error(w, "session error", 500); return }
		http.Redirect(w, r, "/overview", http.StatusFound)
		return
	}
	http.Error(w, "method", 405)
}

func renderErr(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(401)
	tpl.ExecuteTemplate(w, "login", map[string]any{"Error": msg})
}

func ingestFlowHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost { http.Error(w, "method", 405); return }
	var f model.Flow
	if err := json.NewDecoder(r.Body).Decode(&f); err != nil { http.Error(w, err.Error(), 400); return }
	if f.Timestamp.IsZero() { f.Timestamp = time.Now().UTC() }
	st.AddFlow(f); publish("rdk.flow", f); if chSink != nil { chSink.Add(f) }; ale.Evaluate("bps", float64(f.Bytes), f.SrcAddr); ddosEng.Evaluate(f.SrcAddr, f.DstAddr, f.DstPort, f.Proto, f.Packets, f.Bytes, f.Timestamp); writeJSON(w, map[string]any{"ok": true})
}

func ingestFlowsHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost { http.Error(w, "method", 405); return }
	var flows []model.Flow
	if err := json.NewDecoder(r.Body).Decode(&flows); err != nil { http.Error(w, err.Error(), 400); return }
	for i := range flows {
		if flows[i].Timestamp.IsZero() { flows[i].Timestamp = time.Now().UTC() }
		st.AddFlow(flows[i]); publish("rdk.flow", flows[i]); if chSink != nil { chSink.Add(flows[i]) }
	}
	writeJSON(w, map[string]any{"ok": true, "count": len(flows)})
}

func ingestSNMPHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost { http.Error(w, "method", 405); return }
	var m model.SNMPMetric
	if err := json.NewDecoder(r.Body).Decode(&m); err != nil { http.Error(w, err.Error(), 400); return }
	if m.Timestamp.IsZero() { m.Timestamp = time.Now().UTC() }
	st.AddSNMP(m); publish("rdk.snmp", m); writeJSON(w, map[string]any{"ok": true})
}

func ingestAlertHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost { http.Error(w, "method", 405); return }
	var a model.Alert
	if err := json.NewDecoder(r.Body).Decode(&a); err != nil { http.Error(w, err.Error(), 400); return }
	if a.Timestamp.IsZero() { a.Timestamp = time.Now().UTC() }
	st.AddAlert(a); publish("rdk.alert", a); writeJSON(w, map[string]any{"ok": true})
}

func usersHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet { http.Error(w, "method", 405); return }
	writeJSON(w, map[string]any{"ok": true, "users": rbacMgr.List()})
}

func userHandler(w http.ResponseWriter, r *http.Request) {
	username := strings.TrimPrefix(r.URL.Path, "/api/users/")
	switch r.Method {
	case http.MethodGet:
		u, ok := rbacMgr.Get(username)
		if !ok { http.Error(w, "not found", 404); return }
		writeJSON(w, map[string]any{"ok": true, "user": u})
	case http.MethodPut:
		var u rbac.User
		if err := json.NewDecoder(r.Body).Decode(&u); err != nil { http.Error(w, err.Error(), 400); return }
		u.Username = username
		rbacMgr.Set(&u)
		writeJSON(w, map[string]any{"ok": true, "user": u})
	case http.MethodDelete:
		rbacMgr.Delete(username)
		writeJSON(w, map[string]any{"ok": true})
	default:
		http.Error(w, "method", 405)
	}
}

func ioCopy(w http.ResponseWriter, body io.ReadCloser) {
	defer body.Close()
	_, _ = io.Copy(w, body)
}

func ddosTelemetry() map[string]any {
	return telemetry.Snapshot()
}

func recentDetections(dets []detection.Detection, n int) []detection.Detection {
	if len(dets) <= n {
		return dets
	}
	return dets[len(dets)-n:]
}
