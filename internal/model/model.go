package model

import "time"

type Flow struct {
	ID        string    `json:"id"`
	Timestamp time.Time `json:"timestamp"`
	SrcAddr   string    `json:"src_addr"`
	DstAddr   string    `json:"dst_addr"`
	SrcPort   uint16    `json:"src_port"`
	DstPort   uint16    `json:"dst_port"`
	Proto     uint8     `json:"proto"`
	Bytes     uint64    `json:"bytes"`
	Packets   uint64    `json:"packets"`
	Exporter  string    `json:"exporter"`
	Protocol  string    `json:"protocol"`

	// Normalized enrichment fields
	NextHop  string `json:"next_hop,omitempty"`
	InputIf  uint32 `json:"input_if,omitempty"`
	OutputIf uint32 `json:"output_if,omitempty"`
	TCPFlags uint8  `json:"tcp_flags,omitempty"`
	ToS      uint8  `json:"tos,omitempty"`
	SrcAS    uint32 `json:"src_as,omitempty"`
	DstAS    uint32 `json:"dst_as,omitempty"`
}

type SNMPMetric struct {
	Timestamp time.Time `json:"timestamp"`
	Target    string    `json:"target"`
	OID       string    `json:"oid"`
	Name      string    `json:"name"`
	Value     float64   `json:"value"`
	Unit      string    `json:"unit,omitempty"`
}

type Alert struct {
	ID        string         `json:"id"`
	Timestamp time.Time      `json:"timestamp"`
	Severity  string         `json:"severity"`
	RuleName  string         `json:"rule_name"`
	Message   string         `json:"message"`
	Value     float64        `json:"value"`
	Threshold float64        `json:"threshold"`
	Source    string         `json:"source"`
	Meta      map[string]any `json:"meta,omitempty"`
	Resolved  bool           `json:"resolved"`
}

type ProbeResult struct {
	ID        string    `json:"id"`
	Timestamp time.Time `json:"timestamp"`
	Target    string    `json:"target"`
	Type      string    `json:"type"`
	Success   bool      `json:"success"`
	Latency   float64   `json:"latency_ms"`
	Port      uint16    `json:"port,omitempty"`
	Error     string    `json:"error,omitempty"`
}
