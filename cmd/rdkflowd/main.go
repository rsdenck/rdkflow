package main

import (
	"embed"
	"encoding/json"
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
	"rdkflow/internal/model"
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
	tpl     *template.Template
)

func strconvIface(v any) string {
	switch x := v.(type) {
	case float64: return strconv.FormatFloat(x, 'f', 0, 64)
	case int: return strconv.Itoa(x)
	case int64: return strconv.FormatInt(x, 10)
	default: return "0"
	}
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

func render(w http.ResponseWriter, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := tpl.ExecuteTemplate(w, name, data); err != nil {
		log.Printf("template %s: %v", name, err)
		http.Error(w, "template error", 500)
	}
}

func pageData(r *http.Request, title string) map[string]any {
	sess, _ := auth.FromRequest(r)
	user := map[string]string{"Username": "?", "Name": "?"}
	if sess != nil {
		user["Username"] = sess.Username
		user["Name"] = sess.Name
	}
	nav := []struct{ URL, Label, Icon string; Active bool }{
		{"/overview", "Visão geral", "mdi:chart-sankey", r.URL.Path == "/overview"},
		{"/flows", "Flows", "mdi:swap-horizontal", r.URL.Path == "/flows"},
		{"/explorer", "Data Explorer", "mdi:magnify", r.URL.Path == "/explorer"},
		{"/api/exporters", "Exporters", "mdi:server-network", false},
	}
	return map[string]any{"Title": title, "User": user, "NavItems": nav}
}

func loadTemplates() error {
	tpl = template.New("").Funcs(template.FuncMap{})
	_, err := tpl.ParseFS(templateFS, "web/templates/*.html")
	return err
}

func main() {
	if err := loadTemplates(); err != nil {
		log.Fatalf("load templates: %v", err)
	}

	addr := ":9500"
	if v := os.Getenv("RDKFLOW_ADDR"); v != "" { addr = v }
	if nurl := os.Getenv("RDK_NATS_URL"); nurl != "" {
		var err error
		nc, err = nats.Connect(nurl, nats.Name("rdkflowd"))
		if err != nil { log.Printf("nats connect error: %v", err) } else { log.Printf("nats connected: %s", nurl) }
	}
	if chURL := os.Getenv("RDK_CLICKHOUSE_URL"); chURL != "" {
		chSink = storage.NewClickHouse(chURL, os.Getenv("RDK_CLICKHOUSE_TABLE"))
		log.Printf("clickhouse sink enabled: %s", chURL)
	}
	ldapCfg := rdkldap.ConfigFromEnv()
	if ldapCfg.Enabled() { log.Printf("rdkldap enabled: %s", ldapCfg.URL) } else { log.Printf("rdkldap not configured; set RDK_LDAP_URL and RDK_LDAP_BASE_DN") }
	ale.AddRule(alert.Rule{Name: "High bandwidth", Kind: "bandwidth", Field: "bps", Operator: "gt", Threshold: 100000000, For: 30 * time.Second, Severity: "critical"})
	ale.AddRule(alert.Rule{Name: "Low snmp", Kind: "bandwidth", Field: "bps", Operator: "lt", Threshold: 1000, For: 60 * time.Second, Severity: "warning"})
	ale.SetEmit(func(a alert.Alert) { log.Printf("ALERT EMIT %s %s value=%v", a.Severity, a.RuleName, a.Value) })

	mux := http.NewServeMux()

	// Auth
	mux.HandleFunc("/login", loginHandler)
	mux.HandleFunc("/logout", func(w http.ResponseWriter, r *http.Request) { auth.ClearCookie(w); http.Redirect(w, r, "/login", http.StatusFound) })

	// Shell + pages (HTML)
	mux.HandleFunc("/overview", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		d := pageData(r, "Visão geral"); d["ContentTemplate"] = "overview"; render(w, "base", d)
	}))
	mux.HandleFunc("/flows", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		d := pageData(r, "Flows"); d["ContentTemplate"] = "flows"; render(w, "base", d)
	}))
	mux.HandleFunc("/explorer", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		d := pageData(r, "Data Explorer"); d["ContentTemplate"] = "explorer"; render(w, "base", d)
	}))
	mux.HandleFunc("/", requireAuth(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/overview", http.StatusFound) }))

	// HTMX partials (content only)
	mux.HandleFunc("/partial/overview", requireAuth(func(w http.ResponseWriter, r *http.Request) { render(w, "overview", nil) }))
	mux.HandleFunc("/partial/flows", requireAuth(func(w http.ResponseWriter, r *http.Request) { render(w, "flows", nil) }))
	mux.HandleFunc("/partial/explorer", requireAuth(func(w http.ResponseWriter, r *http.Request) { render(w, "explorer", nil) }))

	// Metrics / health / version
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		stt := st.Stats()
		w.Write([]byte("# HELP rdkflow_flows_total Total flows\n# TYPE rdkflow_flows_total counter\nrdkflow_flows_total " + strconvIface(stt["flows"]) + "\n"))
		w.Write([]byte("# HELP rdkflow_snmp_total Total snmp metrics\n# TYPE rdkflow_snmp_total counter\nrdkflow_snmp_total " + strconvIface(stt["snmp"]) + "\n"))
		w.Write([]byte("# HELP rdkflow_alerts_active Active alerts\n# TYPE rdkflow_alerts_active gauge\nrdkflow_alerts_active " + strconvIface(len(ale.Active())) + "\n"))
	})
	mux.HandleFunc("/ready", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, map[string]any{"ok": true, "service": "rdkflowd", "ready": true}) })
	mux.HandleFunc("/version", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, map[string]any{"ok": true, "version": "0.5.1", "service": "rdkflowd"}) })

	// API
	mux.HandleFunc("/api/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"ok": true, "service": "rdkflowd", "ts": time.Now().UTC()})
	})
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
		io.Copy(w, resp.Body)
	}))
	mux.HandleFunc("/api/flows", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit")); if limit == 0 { limit = 100 }
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset")); if offset < 0 { offset = 0 }
		writeJSON(w, map[string]any{"ok": true, "flows": st.Flows(limit, offset), "count": st.FlowsCount(), "limit": limit, "offset": offset})
	}))
	mux.HandleFunc("/api/snmp", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit")); if limit == 0 { limit = 100 }
		writeJSON(w, map[string]any{"ok": true, "snmp": st.SNMP(limit)})
	}))
	mux.HandleFunc("/api/alerts", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit")); if limit == 0 { limit = 100 }
		writeJSON(w, map[string]any{"ok": true, "alerts": st.Alerts(limit)})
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
	mux.HandleFunc("/api/explore", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		groupBy := r.URL.Query().Get("groupBy")
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit")); if limit == 0 { limit = 20 }
		minutes, _ := strconv.Atoi(r.URL.Query().Get("minutes")); if minutes == 0 { minutes = 60 }
		res := st.Explore(q, groupBy, limit, minutes)
		writeJSON(w, map[string]any{"ok": true, "query": q, "groupBy": groupBy, "result": res})
	}))
	mux.HandleFunc("/api/alerts-active", requireAuth(func(w http.ResponseWriter, r *http.Request) { writeJSON(w, map[string]any{"ok": true, "alerts": ale.Active()}) }))
	mux.HandleFunc("/api/alert-rules", requireAuth(func(w http.ResponseWriter, r *http.Request) { writeJSON(w, map[string]any{"ok": true, "rules": ale.Rules()}) }))
	mux.HandleFunc("/api/ingest/flow", requireAuth(ingestFlowHandler))
	mux.HandleFunc("/api/ingest/flows", requireAuth(ingestFlowsHandler))
	mux.HandleFunc("/api/ingest/snmp", requireAuth(ingestSNMPHandler))
	mux.HandleFunc("/api/ingest/alert", requireAuth(ingestAlertHandler))

	log.Printf("rdkflowd listening on %s", addr)
	log.Fatal(http.ListenAndServe(addr, mux))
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
		if ldapCfg.Enabled() {
			u, err := ldapCfg.Authenticate(user, pass)
			if err != nil {
				renderErr(w, "Authentication failed")
				return
			}
			name = u.Name
		} else {
			adminUser := os.Getenv("RDK_ADMIN_USER"); if adminUser == "" { adminUser = "admin" }
			adminPass := os.Getenv("RDK_ADMIN_PASS"); if adminPass == "" { adminPass = "rdkflow" }
			if user != adminUser || pass != adminPass {
				renderErr(w, "Invalid credentials")
				return
			}
			name = user
		}
		sess := auth.Session{Username: user, Name: name, Expires: time.Now().Add(12 * time.Hour)}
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
	st.AddFlow(f); publish("rdk.flow", f); if chSink != nil { chSink.Add(f) }; ale.Evaluate("bps", float64(f.Bytes), f.SrcAddr); writeJSON(w, map[string]any{"ok": true})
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

