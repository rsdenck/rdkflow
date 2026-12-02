package main

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/nats-io/nats.go"
	"rdkflow/internal/model"
	"rdkflow/internal/storage"
	"rdkflow/internal/store"
)

var st = store.New()
var nc *nats.Conn
var chSink *storage.ClickHouseSink

func publish(subject string, v any) {
	if nc == nil { return }
	b, err := json.Marshal(v)
	if err == nil { _ = nc.Publish(subject, b) }
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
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
	mux := http.NewServeMux()
	mux.HandleFunc("/api/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"ok": true, "service": "rdkflowd", "ts": time.Now().UTC()})
	})
	mux.HandleFunc("/api/stats", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, map[string]any{"ok": true, "stats": st.Stats()}) })
	mux.HandleFunc("/api/aggregate", func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("limit")); if n == 0 { n = 10 }
		writeJSON(w, map[string]any{"ok": true, "aggregate": st.Aggregate(n)})
	})
	mux.HandleFunc("/api/exporters", func(w http.ResponseWriter, r *http.Request) {
		url := os.Getenv("RDKIPFIX_STATS_URL")
		if url == "" { url = "http://127.0.0.1:9502/api/exporters" }
		resp, err := http.Get(url)
		if err != nil { writeJSON(w, map[string]any{"ok": false, "error": err.Error()}); return }
		defer resp.Body.Close()
		w.Header().Set("Content-Type", "application/json")
		io.Copy(w, resp.Body)
	})
	mux.HandleFunc("/api/flows", func(w http.ResponseWriter, r *http.Request) {
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit")); if limit == 0 { limit = 100 }
		writeJSON(w, map[string]any{"ok": true, "flows": st.Flows(limit)})
	})
	mux.HandleFunc("/api/snmp", func(w http.ResponseWriter, r *http.Request) {
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit")); if limit == 0 { limit = 100 }
		writeJSON(w, map[string]any{"ok": true, "snmp": st.SNMP(limit)})
	})
	mux.HandleFunc("/api/alerts", func(w http.ResponseWriter, r *http.Request) {
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit")); if limit == 0 { limit = 100 }
		writeJSON(w, map[string]any{"ok": true, "alerts": st.Alerts(limit)})
	})
	mux.HandleFunc("/api/ingest/flow", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost { http.Error(w, "method", 405); return }
		var f model.Flow
		if err := json.NewDecoder(r.Body).Decode(&f); err != nil { http.Error(w, err.Error(), 400); return }
		if f.Timestamp.IsZero() { f.Timestamp = time.Now().UTC() }
		st.AddFlow(f); publish("rdk.flow", f); if chSink != nil { chSink.Add(f) }; writeJSON(w, map[string]any{"ok": true})
	})
	mux.HandleFunc("/api/ingest/flows", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost { http.Error(w, "method", 405); return }
		var flows []model.Flow
		if err := json.NewDecoder(r.Body).Decode(&flows); err != nil { http.Error(w, err.Error(), 400); return }
		for i := range flows {
			if flows[i].Timestamp.IsZero() { flows[i].Timestamp = time.Now().UTC() }
			st.AddFlow(flows[i]); publish("rdk.flow", flows[i]); if chSink != nil { chSink.Add(flows[i]) }
		}
		writeJSON(w, map[string]any{"ok": true, "count": len(flows)})
	})
	mux.HandleFunc("/api/ingest/snmp", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost { http.Error(w, "method", 405); return }
		var m model.SNMPMetric
		if err := json.NewDecoder(r.Body).Decode(&m); err != nil { http.Error(w, err.Error(), 400); return }
		if m.Timestamp.IsZero() { m.Timestamp = time.Now().UTC() }
		st.AddSNMP(m); publish("rdk.snmp", m); writeJSON(w, map[string]any{"ok": true})
	})
	mux.HandleFunc("/api/ingest/alert", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost { http.Error(w, "method", 405); return }
		var a model.Alert
		if err := json.NewDecoder(r.Body).Decode(&a); err != nil { http.Error(w, err.Error(), 400); return }
		if a.Timestamp.IsZero() { a.Timestamp = time.Now().UTC() }
		st.AddAlert(a); publish("rdk.alert", a); writeJSON(w, map[string]any{"ok": true})
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte(indexHTML))
	})
	log.Printf("rdkflowd listening on %s", addr)
	log.Fatal(http.ListenAndServe(addr, mux))
}

const indexHTML = `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>rdkflow</title>
<style>
body{margin:0;background:#09090b;color:#f4f4f5;font-family:Inter,system-ui,sans-serif;font-size:13px}
.wrap{max-width:1400px;margin:0 auto;padding:24px}.top{display:flex;justify-content:space-between;border-bottom:1px solid #1f1f23;padding-bottom:16px;margin-bottom:20px}
h1{margin:0;font:600 28px/1 "Space Grotesk",sans-serif;letter-spacing:-.03em}h1 span{color:#ff6a00}.sub{color:#8a8a93;font:11px "JetBrains Mono",monospace;margin-top:8px}
.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:1px;background:#1f1f23;border:1px solid #1f1f23;margin-bottom:20px}.card{background:#09090b;padding:14px}.k{color:#5f5f66;font-size:11px}.v{font-size:20px;font-weight:500;margin-top:6px}
.block{border:1px solid #1f1f23;margin-bottom:20px}.bh{padding:10px 14px;border-bottom:1px solid #1f1f23;color:#8a8a93;font:11px "JetBrains Mono",monospace}
table{width:100%;border-collapse:collapse}th,td{padding:10px 12px;border-bottom:1px solid #1f1f23;text-align:left;font-size:12px}th{color:#5f5f66;font:500 10px "JetBrains Mono",monospace}
.mono{font-family:"JetBrains Mono",monospace;font-size:11px}.muted{color:#8a8a93}
</style>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&family=Space+Grotesk:wght@600&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
</head><body><div class="wrap">
<div class="top"><div><h1>rdk<span>flow</span></h1><div class="sub">NFA / IRP platform · rdkipfix · rdksnmp · rdkpcap · goNATS</div></div><div class="sub" id="ts">-</div></div>
<div class="grid"><div class="card"><div class="k">flows</div><div class="v" id="s-flows">0</div></div><div class="card"><div class="k">snmp</div><div class="v" id="s-snmp">0</div></div><div class="card"><div class="k">alerts</div><div class="v" id="s-alerts">0</div></div><div class="card"><div class="k">status</div><div class="v" style="font-size:14px;color:#22c55e">online</div></div></div>
<div class="block"><div class="bh">flows</div><div style="overflow:auto"><table><thead><tr><th>time</th><th>src</th><th>dst</th><th>proto</th><th>bytes</th><th>pkts</th><th>exporter</th><th>type</th></tr></thead><tbody id="flows"></tbody></table></div></div>
<div class="block"><div class="bh">snmp</div><div style="overflow:auto"><table><thead><tr><th>time</th><th>target</th><th>name</th><th>oid</th><th>value</th></tr></thead><tbody id="snmp"></tbody></table></div></div>
<div class="block"><div class="bh">alerts</div><div style="overflow:auto"><table><thead><tr><th>time</th><th>severity</th><th>source</th><th>message</th></tr></thead><tbody id="alerts"></tbody></table></div></div>
</div><script>
async function load(){try{const [s,f,n,a]=await Promise.all(['/api/stats','/api/flows?limit=20','/api/snmp?limit=20','/api/alerts?limit=20'].map(u=>fetch(u).then(r=>r.json())));
document.getElementById('s-flows').textContent=s.stats?.flows??0;document.getElementById('s-snmp').textContent=s.stats?.snmp??0;document.getElementById('s-alerts').textContent=s.stats?.alerts??0;
document.getElementById('ts').textContent=new Date().toLocaleString();
const esc=x=>String(x??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
document.getElementById('flows').innerHTML=(f.flows||[]).map(x=>'<tr><td class="mono">'+esc(x.timestamp)+'</td><td class="mono">'+esc(x.src_addr)+':'+esc(x.src_port)+'</td><td class="mono">'+esc(x.dst_addr)+':'+esc(x.dst_port)+'</td><td>'+esc(x.proto)+'</td><td class="mono">'+esc(x.bytes)+'</td><td class="mono">'+esc(x.packets)+'</td><td class="mono">'+esc(x.exporter)+'</td><td>'+esc(x.protocol)+'</td></tr>').join('')||'<tr><td colspan="8" class="muted">sem dados</td></tr>';
document.getElementById('snmp').innerHTML=(n.snmp||[]).map(x=>'<tr><td class="mono">'+esc(x.timestamp)+'</td><td class="mono">'+esc(x.target)+'</td><td>'+esc(x.name)+'</td><td class="mono muted">'+esc(x.oid)+'</td><td class="mono">'+esc(x.value)+'</td></tr>').join('')||'<tr><td colspan="5" class="muted">sem dados</td></tr>';
document.getElementById('alerts').innerHTML=(a.alerts||[]).map(x=>'<tr><td class="mono">'+esc(x.timestamp)+'</td><td>'+esc(x.severity)+'</td><td>'+esc(x.source)+'</td><td>'+esc(x.message)+'</td></tr>').join('')||'<tr><td colspan="4" class="muted">sem dados</td></tr>';
}catch(e){}} load(); setInterval(load,5000);
</script></body></html>`
