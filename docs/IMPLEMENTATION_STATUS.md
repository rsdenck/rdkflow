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
| rdkipfixd (collector) | In Progress | NFv5 (tested), NFv9 template baseline, IPFIX baseline, sFlow v5 detection; needs full template lifecycle, IE registry, enterprise fields |
| rdksnmpd (SNMP) | In Progress | gosnmp polling baseline; needs discovery, IF-MIB walk, 64-bit counters, delta calc |
| rdkpcapd (pcap) | Implemented | gopacket capture and flow metadata ingestion baseline |
| rdkbgp | Planned | BGP intelligence/enrichment not implemented |
| rdkprobe | Planned | Active probes not implemented |
| rdkanalytics | In Progress | Basic top-N aggregation in store/API; no ClickHouse, no historical rollups |
| rdkalert | Planned | Alert engine not implemented |
| rdkdns/enrichment | Planned | DNS/GeoIP/ASN enrichment not implemented |
| Storage (ClickHouse/Postgres) | Planned | In-memory store only |
| NATS JetStream | In Progress | Optional NATS publish hook; no JetStream contracts/consumers |
| Web Console | In Progress | Basic dashboard; not full Phase 2 console |
| Security/RBAC | Planned | No auth/RBAC/TLS yet |
| Tests/CI | In Progress | Unit tests being added; no CI pipeline yet |

## Phase 2 Priority (Flow Engine)

- [x] NetFlow v5 decoder (unit tested)
- [x] NetFlow v9 template cache baseline
- [x] IPFIX template cache baseline
- [x] sFlow v5 detection/listener
- [x] Multi-port UDP listeners
- [x] Normalized flow ingestion model
- [ ] NetFlow v9 options/templates expiration/refresh semantics
- [ ] IPFIX enterprise information elements and variable-length fields
- [ ] Full sFlow sampled record decoding
- [ ] J-Flow / NetStream decoders
- [ ] Exporter registry/statistics/drops
- [ ] ClickHouse persistence and batch inserts
- [ ] Decoder/normalization test fixtures and benchmarks
