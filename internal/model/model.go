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

// DDoS Detection Models

type Detection struct {
	ID          string    `json:"id"`
	Timestamp   time.Time `json:"timestamp"`
	Type        string    `json:"type"`           // udp_flood, icmp_flood, tcp_syn_flood, amplification, etc.
	SubType     string    `json:"sub_type,omitempty"`
	Severity    string    `json:"severity"`       // critical, high, medium, low, info
	Confidence  float64   `json:"confidence"`     // 0.0 to 1.0
	Score       float64   `json:"score"`          // anomaly score
	Target      string    `json:"target"`         // destination IP
	TargetPort  uint16    `json:"target_port,omitempty"`
	Source      string    `json:"source,omitempty"` // source IP or "distributed"
	SourceASN   uint32    `json:"source_asn,omitempty"`
	DestASN     uint32    `json:"dest_asn,omitempty"`
	Prefix      string    `json:"prefix,omitempty"`
	Packets     uint64    `json:"packets"`
	Bytes       uint64    `json:"bytes"`
	Pps         float64   `json:"pps"`
	Bps         float64   `json:"bps"`
	Flows       uint64    `json:"flows"`
	Proto       uint8     `json:"proto"`
	Exporter    string    `json:"exporter,omitempty"`
	InputIf     uint32    `json:"input_if,omitempty"`
	OutputIf    uint32    `json:"output_if,omitempty"`
	Message     string    `json:"message"`
	Evidence    string    `json:"evidence,omitempty"`
	Resolved    bool      `json:"resolved"`
	IncidentID  string    `json:"incident_id,omitempty"`
}

type Incident struct {
	ID          string    `json:"id"`
	Timestamp   time.Time `json:"timestamp"`
	FirstSeen   time.Time `json:"first_seen"`
	LastSeen    time.Time `json:"last_seen"`
	Type        string    `json:"type"`
	Severity    string    `json:"severity"`
	Confidence  float64   `json:"confidence"`
	Status      string    `json:"status"` // detected, investigating, confirmed, mitigation_pending, mitigating, mitigated, resolved, false_positive, suppressed, reopened, failed
	Target      string    `json:"target"`
	TargetPort  uint16    `json:"target_port,omitempty"`
	Source      string    `json:"source,omitempty"`
	Packets     uint64    `json:"packets"`
	Bytes       uint64    `json:"bytes"`
	PeakPps     float64   `json:"peak_pps"`
	PeakBps     float64   `json:"peak_bps"`
	Proto       uint8     `json:"proto"`
	Exporter    string    `json:"exporter,omitempty"`
	Message     string    `json:"message"`
	Evidence    string    `json:"evidence,omitempty"`
	Detections  []Detection `json:"detections,omitempty"`
	Timeline    []IncidentTimelineEntry `json:"timeline,omitempty"`
	Resolved    bool      `json:"resolved"`
	Mitigation  *MitigationStatus `json:"mitigation,omitempty"`
}

type IncidentTimelineEntry struct {
	Timestamp time.Time `json:"timestamp"`
	Event     string    `json:"event"`
	Detail    string    `json:"detail,omitempty"`
	Operator  string    `json:"operator,omitempty"`
}

type MitigationStatus struct {
	Enabled       bool      `json:"enabled"`
	Mode          string    `json:"mode"` // detection_only, dry_run, active
	Action        string    `json:"action,omitempty"` // flowspec, rtbh, acl, firewall
	Target        string    `json:"target,omitempty"`
	Approved      bool      `json:"approved"`
	Approver      string    `json:"approver,omitempty"`
	ApprovedAt    time.Time `json:"approved_at,omitempty"`
	ExecutedAt    time.Time `json:"executed_at,omitempty"`
	RolledBack    bool      `json:"rolled_back"`
	RolledBackAt  time.Time `json:"rolled_back_at,omitempty"`
	ExpiresAt     time.Time `json:"expires_at,omitempty"`
	Evidence      string    `json:"evidence,omitempty"`
}

type Policy struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Enabled     bool      `json:"enabled"`
	Type        string    `json:"type"` // volumetric, protocol, behavioral, amplification
	Field       string    `json:"field"`
	Operator    string    `json:"operator"` // gt, lt, eq
	Threshold   float64   `json:"threshold"`
	For         int       `json:"for"` // seconds
	Severity    string    `json:"severity"`
	Confidence  float64   `json:"confidence"`
	Baseline    bool      `json:"baseline"` // use baseline comparison
	BaselineDev float64   `json:"baseline_dev,omitempty"` // standard deviations
	Mitigation  bool      `json:"mitigation"` // auto-mitigate (requires approval)
	Description string    `json:"description,omitempty"`
}

type Baseline struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Field       string    `json:"field"`
	Dimension   string    `json:"dimension"` // per_interface, per_destination, per_prefix, per_protocol
	Value       string    `json:"value"` // dimension value
	EWMA        float64   `json:"ewma"`
	StdDev      float64   `json:"std_dev"`
	Min         float64   `json:"min"`
	Max         float64   `json:"max"`
	Count       uint64    `json:"count"`
	LastUpdated time.Time `json:"last_updated"`
	Learning    bool      `json:"learning"`
}

type NormalizedFlow struct {
	Timestamp   time.Time `json:"timestamp"`
	SrcAddr     string    `json:"src_addr"`
	DstAddr     string    `json:"dst_addr"`
	SrcPort     uint16    `json:"src_port"`
	DstPort     uint16    `json:"dst_port"`
	Proto       uint8     `json:"proto"`
	Bytes       uint64    `json:"bytes"`
	Packets     uint64    `json:"packets"`
	Flows       uint64    `json:"flows"`
	Exporter    string    `json:"exporter,omitempty"`
	InputIf     uint32    `json:"input_if,omitempty"`
	OutputIf    uint32    `json:"output_if,omitempty"`
	TCPFlags    uint8     `json:"tcp_flags,omitempty"`
	SrcASN      uint32    `json:"src_asn,omitempty"`
	DstASN      uint32    `json:"dst_asn,omitempty"`
	SrcPrefix   string    `json:"src_prefix,omitempty"`
	DstPrefix   string    `json:"dst_prefix,omitempty"`
	Sampling    uint32    `json:"sampling,omitempty"`
	IPVersion   uint8     `json:"ip_version"` // 4 or 6
}
