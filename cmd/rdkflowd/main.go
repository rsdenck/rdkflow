package main

import (
	"encoding/json"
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

var st = store.New()
var nc *nats.Conn
var chSink *storage.ClickHouseSink
var ale = alert.New()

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

func main() {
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
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		stt := st.Stats()
		w.Write([]byte("# HELP rdkflow_flows_total Total flows\n# TYPE rdkflow_flows_total counter\nrdkflow_flows_total " + strconvIface(stt["flows"]) + "\n"))
		w.Write([]byte("# HELP rdkflow_snmp_total Total snmp metrics\n# TYPE rdkflow_snmp_total counter\nrdkflow_snmp_total " + strconvIface(stt["snmp"]) + "\n"))
		w.Write([]byte("# HELP rdkflow_alerts_active Active alerts\n# TYPE rdkflow_alerts_active gauge\nrdkflow_alerts_active " + strconvIface(len(ale.Active())) + "\n"))
	})
	mux.HandleFunc("/ready", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, map[string]any{"ok": true, "service": "rdkflowd", "ready": true}) })
	mux.HandleFunc("/version", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, map[string]any{"ok": true, "version": "0.4.0", "service": "rdkflowd"}) })
	mux.HandleFunc("/api/alerts-active", requireAuth(func(w http.ResponseWriter, r *http.Request) { writeJSON(w, map[string]any{"ok": true, "alerts": ale.Active()}) }))
	mux.HandleFunc("/api/alert-rules", requireAuth(func(w http.ResponseWriter, r *http.Request) { writeJSON(w, map[string]any{"ok": true, "rules": ale.Rules()}) }))
	mux.HandleFunc("/api/timeseries", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		m, _ := strconv.Atoi(r.URL.Query().Get("minutes")); if m == 0 { m = 60 }
		writeJSON(w, map[string]any{"ok": true, "timeseries": st.TimeSeries(m)})
	}))
	mux.HandleFunc("/api/toptalkers", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("limit")); if n == 0 { n = 10 }
		m, _ := strconv.Atoi(r.URL.Query().Get("minutes")); if m == 0 { m = 60 }
		writeJSON(w, map[string]any{"ok": true, "toptalkers": st.TopTalkers(n, m)})
	}))
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := auth.FromRequest(r); ok { http.Redirect(w, r, "/", http.StatusFound); return }
		if r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Write([]byte(loginHTML))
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
				if err != nil { w.Header().Set("Content-Type","text/html; charset=utf-8"); w.WriteHeader(401); w.Write([]byte(strings.Replace(loginHTML, "<!--ERR-->", "<div class='err'>Authentication failed</div>", 1))); return }
				name = u.Name
			} else {
				// dev fallback: local admin
				adminUser := os.Getenv("RDK_ADMIN_USER"); if adminUser == "" { adminUser = "admin" }
				adminPass := os.Getenv("RDK_ADMIN_PASS"); if adminPass == "" { adminPass = "rdkflow" }
				if user != adminUser || pass != adminPass { w.Header().Set("Content-Type","text/html; charset=utf-8"); w.WriteHeader(401); w.Write([]byte(strings.Replace(loginHTML, "<!--ERR-->", "<div class='err'>Invalid credentials</div>", 1))); return }
				name = user
			}
			sess := auth.Session{Username: user, Name: name, Expires: time.Now().Add(12 * time.Hour)}
			if err := auth.SetCookie(w, sess); err != nil { http.Error(w, "session error", 500); return }
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		http.Error(w, "method", 405)
	})
	mux.HandleFunc("/logout", func(w http.ResponseWriter, r *http.Request) { auth.ClearCookie(w); http.Redirect(w, r, "/login", http.StatusFound) })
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
		writeJSON(w, map[string]any{"ok": true, "flows": st.Flows(limit)})
	}))
	mux.HandleFunc("/api/snmp", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit")); if limit == 0 { limit = 100 }
		writeJSON(w, map[string]any{"ok": true, "snmp": st.SNMP(limit)})
	}))
	mux.HandleFunc("/api/alerts", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit")); if limit == 0 { limit = 100 }
		writeJSON(w, map[string]any{"ok": true, "alerts": st.Alerts(limit)})
	}))
	mux.HandleFunc("/api/ingest/flow", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost { http.Error(w, "method", 405); return }
		var f model.Flow
		if err := json.NewDecoder(r.Body).Decode(&f); err != nil { http.Error(w, err.Error(), 400); return }
		if f.Timestamp.IsZero() { f.Timestamp = time.Now().UTC() }
		st.AddFlow(f); publish("rdk.flow", f); if chSink != nil { chSink.Add(f) }; ale.Evaluate("bps", float64(f.Bytes), f.SrcAddr); writeJSON(w, map[string]any{"ok": true})
	}))
	mux.HandleFunc("/api/ingest/flows", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost { http.Error(w, "method", 405); return }
		var flows []model.Flow
		if err := json.NewDecoder(r.Body).Decode(&flows); err != nil { http.Error(w, err.Error(), 400); return }
		for i := range flows {
			if flows[i].Timestamp.IsZero() { flows[i].Timestamp = time.Now().UTC() }
			st.AddFlow(flows[i]); publish("rdk.flow", flows[i]); if chSink != nil { chSink.Add(flows[i]) }
		}
		writeJSON(w, map[string]any{"ok": true, "count": len(flows)})
	}))
	mux.HandleFunc("/api/ingest/snmp", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost { http.Error(w, "method", 405); return }
		var m model.SNMPMetric
		if err := json.NewDecoder(r.Body).Decode(&m); err != nil { http.Error(w, err.Error(), 400); return }
		if m.Timestamp.IsZero() { m.Timestamp = time.Now().UTC() }
		st.AddSNMP(m); publish("rdk.snmp", m); writeJSON(w, map[string]any{"ok": true})
	}))
	mux.HandleFunc("/api/ingest/alert", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost { http.Error(w, "method", 405); return }
		var a model.Alert
		if err := json.NewDecoder(r.Body).Decode(&a); err != nil { http.Error(w, err.Error(), 400); return }
		if a.Timestamp.IsZero() { a.Timestamp = time.Now().UTC() }
		st.AddAlert(a); publish("rdk.alert", a); writeJSON(w, map[string]any{"ok": true})
	}))
	mux.HandleFunc("/", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte(indexHTML))
	}))
	log.Printf("rdkflowd listening on %s", addr)
	log.Fatal(http.ListenAndServe(addr, mux))
}

const loginHTML = `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>rdkflow login</title>
<script src="https://code.iconify.design/iconify-icon/2.1.0/iconify-icon.min.js"></script>
<style>
body{margin:0;min-height:100vh;display:grid;place-items:center;background:#09090b;color:#f4f4f5;font-family:Inter,system-ui,sans-serif}
.box{width:min(420px,calc(100vw - 32px));border:1px solid #1f1f23;background:#0f0f12;padding:28px}
h1{margin:0 0 6px;font:600 28px/1 "Space Grotesk",sans-serif;letter-spacing:-.03em}h1 span{color:#ff6a00}
.sub{color:#8a8a93;font:12px "JetBrains Mono",monospace;margin-bottom:24px}
label{display:block;color:#a1a1aa;font-size:12px;margin-bottom:6px}
input{width:100%;box-sizing:border-box;background:#09090b;border:1px solid #27272d;color:#f4f4f5;padding:11px 12px;font:14px Inter,sans-serif;margin-bottom:14px}
input:focus{outline:none;border-color:#ff6a00}
button{width:100%;background:#ff6a00;color:#09090b;border:0;padding:11px 12px;font:600 13px Inter,sans-serif;cursor:pointer}
button:hover{filter:brightness(1.05)}
.err{background:#2a1111;border:1px solid #7f1d1d;color:#fca5a5;padding:10px 12px;font-size:12px;margin-bottom:14px}
.meta{margin-top:18px;color:#71717a;font:11px "JetBrains Mono",monospace;display:flex;gap:8px;align-items:center}
</style>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&family=Space+Grotesk:wght@600&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
</head><body>
<form class="box" method="post" action="/login">
  <h1>rdk<span>flow</span></h1>
  <div class="sub">Network Intelligence & Flow Analytics</div>
  <!--ERR-->
  <label for="username">Username</label>
  <input id="username" name="username" autocomplete="username" required>
  <label for="password">Password</label>
  <input id="password" name="password" type="password" autocomplete="current-password" required>
  <button type="submit">Sign in</button>
  <div class="meta"><iconify-icon icon="mdi:shield-lock-outline"></iconify-icon> LDAP authentication via rdkldap</div>
</form>
</body></html>`

const indexHTML = `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>rdkflow</title>
<script src="https://code.iconify.design/iconify-icon/2.1.0/iconify-icon.min.js"></script>
<style>
body{margin:0;background:#09090b;color:#f4f4f5;font-family:Inter,system-ui,sans-serif;font-size:13px}
.wrap{max-width:1400px;margin:0 auto;padding:24px}.top{display:flex;justify-content:space-between;align-items:flex-start;border-bottom:1px solid #1f1f23;padding-bottom:16px;margin-bottom:20px}
h1{margin:0;font:600 28px/1 "Space Grotesk",sans-serif;letter-spacing:-.03em}h1 span{color:#ff6a00}.sub{color:#8a8a93;font:11px "JetBrains Mono",monospace;margin-top:8px}
.topr{display:flex;gap:12px;align-items:center;color:#8a8a93;font:11px "JetBrains Mono",monospace}
.topr a{color:#f4f4f5;text-decoration:none;border:1px solid #27272d;padding:6px 10px;display:inline-flex;gap:6px;align-items:center}
.topr a:hover{border-color:#ff6a00;color:#ff6a00}
.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:1px;background:#1f1f23;border:1px solid #1f1f23;margin-bottom:20px}.card{background:#09090b;padding:14px}.k{color:#5f5f66;font-size:11px;display:flex;gap:6px;align-items:center}.v{font-size:20px;font-weight:500;margin-top:6px}
.block{border:1px solid #1f1f23;margin-bottom:20px}.bh{padding:10px 14px;border-bottom:1px solid #1f1f23;color:#8a8a93;font:11px "JetBrains Mono",monospace;display:flex;gap:8px;align-items:center}
table{width:100%;border-collapse:collapse}th,td{padding:10px 12px;border-bottom:1px solid #1f1f23;text-align:left;font-size:12px}th{color:#5f5f66;font:500 10px "JetBrains Mono",monospace}
.mono{font-family:"JetBrains Mono",monospace;font-size:11px}.muted{color:#8a8a93}
</style>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&family=Space+Grotesk:wght@600&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
</head><body><div class="wrap">
<div class="top"><div><h1>rdk<span>flow</span></h1><div class="sub">Network Intelligence & Flow Analytics · NFv5/NFv9/IPFIX/sFlow · rdkipfix · rdksnmp · rdkpcap</div></div><div class="topr"><span id="ts">-</span><a href="/logout"><iconify-icon icon="mdi:logout"></iconify-icon>Logout</a></div></div>
<div class="grid">
  <div class="card"><div class="k"><iconify-icon icon="mdi:swap-horizontal"></iconify-icon>flows</div><div class="v" id="s-flows">0</div></div>
  <div class="card"><div class="k"><iconify-icon icon="mdi:access-point-network"></iconify-icon>snmp</div><div class="v" id="s-snmp">0</div></div>
  <div class="card"><div class="k"><iconify-icon icon="mdi:alert-outline"></iconify-icon>alerts</div><div class="v" id="s-alerts">0</div></div>
  <div class="card"><div class="k"><iconify-icon icon="mdi:check-circle-outline"></iconify-icon>status</div><div class="v" style="font-size:14px;color:#22c55e">online</div></div>
</div>
<div class="block"><div class="bh"><iconify-icon icon="mdi:chart-timeline-variant"></iconify-icon>flows</div><div style="overflow:auto"><table><thead><tr><th>time</th><th>src</th><th>dst</th><th>proto</th><th>bytes</th><th>pkts</th><th>exporter</th><th>type</th></tr></thead><tbody id="flows"></tbody></table></div></div>
<div class="block"><div class="bh"><iconify-icon icon="mdi:lan"></iconify-icon>snmp</div><div style="overflow:auto"><table><thead><tr><th>time</th><th>target</th><th>name</th><th>oid</th><th>value</th></tr></thead><tbody id="snmp"></tbody></table></div></div>
<div class="block"><div class="bh"><iconify-icon icon="mdi:bell-outline"></iconify-icon>alerts</div><div style="overflow:auto"><table><thead><tr><th>time</th><th>severity</th><th>source</th><th>message</th></tr></thead><tbody id="alerts"></tbody></table></div></div>
</div><script>
async function load(){try{const [s,f,n,a]=await Promise.all(['/api/stats','/api/flows?limit=20','/api/snmp?limit=20','/api/alerts?limit=20'].map(u=>fetch(u,{credentials:'same-origin'}).then(r=>r.json())));
document.getElementById('s-flows').textContent=s.stats?.flows??0;document.getElementById('s-snmp').textContent=s.stats?.snmp??0;document.getElementById('s-alerts').textContent=s.stats?.alerts??0;
document.getElementById('ts').textContent=new Date().toLocaleString();
const esc=x=>String(x??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
document.getElementById('flows').innerHTML=(f.flows||[]).map(x=>'<tr><td class="mono">'+esc(x.timestamp)+'</td><td class="mono">'+esc(x.src_addr)+':'+esc(x.src_port)+'</td><td class="mono">'+esc(x.dst_addr)+':'+esc(x.dst_port)+'</td><td>'+esc(x.proto)+'</td><td class="mono">'+esc(x.bytes)+'</td><td class="mono">'+esc(x.packets)+'</td><td class="mono">'+esc(x.exporter)+'</td><td>'+esc(x.protocol)+'</td></tr>').join('')||'<tr><td colspan="8" class="muted">sem dados</td></tr>';
document.getElementById('snmp').innerHTML=(n.snmp||[]).map(x=>'<tr><td class="mono">'+esc(x.timestamp)+'</td><td class="mono">'+esc(x.target)+'</td><td>'+esc(x.name)+'</td><td class="mono muted">'+esc(x.oid)+'</td><td class="mono">'+esc(x.value)+'</td></tr>').join('')||'<tr><td colspan="5" class="muted">sem dados</td></tr>';
document.getElementById('alerts').innerHTML=(a.alerts||[]).map(x=>'<tr><td class="mono">'+esc(x.timestamp)+'</td><td>'+esc(x.severity)+'</td><td>'+esc(x.source)+'</td><td>'+esc(x.message)+'</td></tr>').join('')||'<tr><td colspan="4" class="muted">sem dados</td></tr>';
}catch(e){}} load(); setInterval(load,5000);
</script></body></html>`
