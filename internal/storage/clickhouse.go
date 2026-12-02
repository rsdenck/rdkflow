package storage

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"rdkflow/internal/model"
)

type ClickHouseSink struct {
	baseURL string
	table   string
	client  *http.Client
	mu      sync.Mutex
	batch   []model.Flow
	max     int
	flush   time.Duration
	stop    chan struct{}
}

func NewClickHouse(baseURL, table string) *ClickHouseSink {
	if table == "" { table = "rdkflow.flows" }
	s := &ClickHouseSink{baseURL: strings.TrimRight(baseURL, "/"), table: table, client: &http.Client{Timeout: 5 * time.Second}, max: 500, flush: 5 * time.Second, stop: make(chan struct{})}
	go s.loop()
	return s
}

func (s *ClickHouseSink) TableName() string { return s.table }

func (s *ClickHouseSink) loop() {
	t := time.NewTicker(s.flush)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			s.Flush()
		case <-s.stop:
			s.Flush()
			return
		}
	}
}

func (s *ClickHouseSink) Add(f model.Flow) {
	s.mu.Lock()
	s.batch = append(s.batch, f)
	shouldFlush := len(s.batch) >= s.max
	s.mu.Unlock()
	if shouldFlush { s.Flush() }
}

func (s *ClickHouseSink) Flush() {
	s.mu.Lock()
	if len(s.batch) == 0 { s.mu.Unlock(); return }
	batch := s.batch
	s.batch = nil
	s.mu.Unlock()

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for _, f := range batch {
		row := map[string]any{
			"timestamp": f.Timestamp.UTC().Format("2006-01-02 15:04:05"),
			"src_addr": f.SrcAddr, "dst_addr": f.DstAddr,
			"src_port": f.SrcPort, "dst_port": f.DstPort,
			"proto": f.Proto, "bytes": f.Bytes, "packets": f.Packets,
			"exporter": f.Exporter, "protocol": f.Protocol,
			"next_hop": f.NextHop, "input_if": f.InputIf, "output_if": f.OutputIf,
			"tcp_flags": f.TCPFlags, "tos": f.ToS, "src_as": f.SrcAS, "dst_as": f.DstAS,
		}
		if err := enc.Encode(row); err != nil { log.Printf("clickhouse encode: %v", err); return }
	}
	q := fmt.Sprintf("INSERT INTO %s FORMAT JSONEachRow", s.table)
	endpoint := s.baseURL + "/?query=" + url.QueryEscape(q)
	req, err := http.NewRequest("POST", endpoint, &buf)
	if err != nil { log.Printf("clickhouse req: %v", err); return }
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil { log.Printf("clickhouse flush: %v", err); return }
	defer resp.Body.Close()
	if resp.StatusCode >= 300 { log.Printf("clickhouse flush status: %s", resp.Status) }
}

// EnsureSchema creates the flows table if it does not exist.
func (s *ClickHouseSink) EnsureSchema() error {
	ddl := fmt.Sprintf(`
CREATE TABLE IF NOT EXISTS %s (
    timestamp DateTime64(3),
    src_addr String,
    dst_addr String,
    src_port UInt16,
    dst_port UInt16,
    proto UInt8,
    bytes UInt64,
    packets UInt64,
    exporter String,
    protocol String,
    next_hop String,
    input_if UInt32,
    output_if UInt32,
    tcp_flags UInt8,
    tos UInt8,
    src_as UInt32,
    dst_as UInt32
) ENGINE = MergeTree()
PARTITION BY toYYYYMM(timestamp)
ORDER BY (timestamp, exporter, src_addr, dst_addr)
TTL timestamp + toIntervalDay(30)
SETTINGS index_granularity = 8192`, s.table)
	endpoint := s.baseURL + "/?query=" + url.QueryEscape(ddl)
	req, err := http.NewRequest("POST", endpoint, nil)
	if err != nil {
		return err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("schema status: %s", resp.Status)
	}
	log.Printf("clickhouse schema ensured: %s", s.table)
	return nil
}
