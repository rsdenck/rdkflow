# rdkFlow Implementation Status

This document tracks implementation maturity against the Phase 2 specification (`pt/fase2.md`).

## Status Legend

- Planned: not started
- In Progress: partial implementation
- Implemented: functional baseline exists
- Tested: automated tests cover baseline behavior
- Production Ready: hardened, documented, and operationally validated

## Component Matrix

| Component | Status | Notes |
|---|---|---|
| rdkflowd (core API/store/UI) | Implemented | HTTP API, in-memory aggregation, dashboard, ingestion; no persistent TSDB yet |
| rdkipfixd (collector) | In Progress | NFv5/NFv9/IPFIX/sFlow baseline, template TTL cache, exporter stats, multi-port UDP; needs full IE registry, enterprise/variable-length, full sFlow decode, J-Flow/NetStream |
| rdksnmpd (SNMP) | Implemented | gosnmp + delta engine, 32/64-bit counters, rollover, bps/pps/util, IF-MIB discovery |
| rdkpcapd (pcap) | Implemented | gopacket capture and flow metadata ingestion baseline |
| rdkbgp | Implemented | Peer management, TCP:179 connection loop, state machine, stats API |
| rdkprobe | Implemented | ICMP, TCP, DNS, HTTP active probes with latency; proxy in rdkflowd |
| rdkanalytics | In Progress | Basic top-N aggregation in store/API; no ClickHouse, no historical rollups |
| rdkalert | Implemented | Alert engine baseline with rules, thresholds, duration, auto-resolution |
| rdkdns/enrichment | Planned | DNS/GeoIP/ASN enrichment not implemented |
| Storage (ClickHouse/Postgres) | In Progress | Optional ClickHouse HTTP sink (JSONEachRow batch); PostgreSQL/config store not implemented |
| NATS JetStream | In Progress | Optional NATS publish hook; no JetStream contracts/consumers |
| Web Console | Implemented | + SNMP, Alerts, Users (RBAC), Probes pages; RBAC-filtered navigation |
| Security/RBAC | Implemented | RBAC roles/permissions, user management API, LDAP group-to-role mapping; TLS pending |
| Tests/CI | In Progress | Unit tests being added; no CI pipeline yet |

## Phase 2 Priority (Flow Engine)

- [x] NetFlow v5 decoder (unit tested)
- [x] NetFlow v9 template cache baseline (TTL, tests)
- [x] IPFIX template cache baseline (TTL, tests)
- [x] sFlow v5 detection/listener
- [x] Multi-port UDP listeners
- [x] Normalized flow ingestion model
- [x] Template TTL expiration baseline (refresh/option templates pending)
- [ ] IPFIX enterprise information elements and variable-length fields
- [ ] Full sFlow sampled record decoding
- [ ] J-Flow / NetStream decoders
- [x] Exporter statistics baseline (packets/flows/errors/templates/protocol counters)
- [x] ClickHouse sink baseline (optional, batch JSONEachRow)
- [ ] Decoder/normalization test fixtures and benchmarks
