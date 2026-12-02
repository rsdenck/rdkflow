# rdkflow

rdkflow is a Go-based network observability and flow intelligence platform developed under the RDK engine. It provides flow ingestion, network traffic analysis, SNMP telemetry collection, packet capture integration, and an API/UI layer for operational visibility.

Repository: `rsdenck/rdkflow`

## Overview

The RDK platform is designed as a complete network flow and telemetry engine. It focuses on:

- Flow collection and normalization (NetFlow v5/v9, IPFIX, sFlow, extensible)
- Network flow analysis and aggregation
- SNMP polling and device telemetry
- Packet capture integration (libpcap/gopacket)
- Eventing and transport integration (NATS)
- Routing intelligence integration (BGP/control-plane extensibility)
- Operational API and web dashboard

This repository contains the initial Go implementation of the RDK engine and its core services.

## Architecture

| Component | Binary | Purpose | Default |
|---|---|---|---|
| rdkflowd | `cmd/rdkflowd` | Central API, aggregation store, web dashboard, ingestion endpoints | `:9500` |
| rdkipfixd | `cmd/rdkipfixd` | UDP flow collector (NetFlow v5/v9, IPFIX, sFlow baseline) | `:2055/:4739/:6343 udp` |
| rdksnmpd | `cmd/rdksnmpd` | SNMP polling agent, metric ingestion | interval-based |
| rdkpcapd | `cmd/rdkpcapd` | Packet capture collector using gopacket/libpcap | interface-based |

### Data Flow

1. Exporters/devices send flow records to `rdkipfixd` (NetFlow/IPFIX).
2. `rdksnmpd` polls SNMP targets and collects interface/device metrics.
3. `rdkpcapd` captures packets from selected interfaces and generates flow metadata.
4. Collectors ingest normalized records into `rdkflowd` through HTTP ingestion APIs.
5. `rdkflowd` stores, aggregates, and exposes data via REST API and dashboard.

## Technology Stack

The RDK platform is aligned with the following Go/network ecosystem:

- Go (engine implementation)
- libpcap / gopacket (packet capture and decoding)
- goflow2 concepts (flow collection pipeline)
- goSNMP (SNMP telemetry)
- goBGP (routing intelligence/control-plane integration)
- goIPFIX / goFLOW (flow decoding and normalization)
- goNATS / NATS (event bus and streaming transport)

Current implementation status in this repository:

- Implemented: `rdkflowd`, `rdkipfixd` (NetFlow v5, NetFlow v9 templates, IPFIX baseline, sFlow v5 detection), `rdksnmpd` (gosnmp), `rdkpcapd` (gopacket/libpcap), NATS publish hook
- Planned/integration-ready: full NetFlow v9/IPFIX template handling, sFlow, NATS bus, goBGP routing intelligence, persistent storage, correlation engine

## Repository Structure

```text
.
├── cmd/
│   ├── rdkflowd/        # API, dashboard, ingestion, aggregation
│   ├── rdkipfixd/       # NetFlow/IPFIX UDP collector
│   ├── rdksnmpd/        # SNMP poller
│   └── rdkpcapd/        # libpcap/gopacket capture agent
├── internal/
│   ├── model/           # Shared data models
│   └── store/           # In-memory store (MVP)
├── configs/
│   └── rdkflow.env      # Service environment configuration
├── deploy/              # Deployment manifests/scripts
├── scripts/             # Operational scripts
└── README.md
```

## Build

Requirements:

- Go 1.22+ (tested with Go 1.26)
- libpcap / libpcap-devel (for `rdkpcapd`)
- SNMP tools (optional runtime dependency for `rdksnmpd` exec mode)

Build all binaries:

```bash
go mod tidy
go build -o bin/rdkflowd ./cmd/rdkflowd
go build -o bin/rdkipfixd ./cmd/rdkipfixd
go build -o bin/rdksnmpd ./cmd/rdksnmpd
go build -o bin/rdkpcapd ./cmd/rdkpcapd
```

## Configuration

Environment file: `configs/rdkflow.env`

```env
RDKFLOW_ADDR=:9500
RDKIPFIX_LISTEN=:2055
RDKFLOW_ENDPOINT=http://127.0.0.1:9500/api/ingest/flow
RDKSNMP_TARGET=127.0.0.1
RDKSNMP_COMMUNITY=public
RDKPCAP_IFACE=ens256
```

## Running

### Manual

```bash
./bin/rdkflowd
./bin/rdkipfixd
./bin/rdksnmpd
./bin/rdkpcapd
```

### systemd

Service units can be installed for:

- `rdkflowd.service`
- `rdkipfixd.service`
- `rdksnmpd.service`
- `rdkpcapd.service`

Example:

```bash
systemctl daemon-reload
systemctl enable --now rdkflowd rdkipfixd rdksnmpd rdkpcapd
systemctl status rdkflowd rdkipfixd rdksnmpd rdkpcapd
```

## API

Base URL: `http://127.0.0.1:9500`

| Method | Endpoint | Description |
|---|---|---|
| GET | `/api/health` | Service health |
| GET | `/api/stats` | Store/engine stats |
| GET | `/api/aggregate?limit=10` | Top talkers/ports/protocols aggregation |
| GET | `/api/flows?limit=100` | Recent flows |
| GET | `/api/snmp?limit=100` | Recent SNMP metrics |
| GET | `/api/alerts?limit=100` | Recent alerts |
| POST | `/api/ingest/flow` | Ingest flow record |
| POST | `/api/ingest/snmp` | Ingest SNMP metric |
| POST | `/api/ingest/alert` | Ingest alert/event |

### Flow Ingestion Example

```bash
curl -s -X POST http://127.0.0.1:9500/api/ingest/flow \
  -H 'Content-Type: application/json' \
  -d '{
    "src_addr":"10.0.0.10","dst_addr":"10.124.200.10",
    "src_port":443,"dst_port":55222,"proto":6,
    "bytes":1500,"packets":3,"exporter":"edge-gw","protocol":"netflow-v5"
  }'
```

## Authentication (rdkldap)

rdkFlow supports LDAP authentication through `internal/rdkldap`.

Environment variables:

- `RDK_LDAP_URL` - LDAP server URL (e.g. `ldaps://ldap.example.com:636`)
- `RDK_LDAP_BASE_DN` - search base DN
- `RDK_LDAP_BIND_DN` / `RDK_LDAP_BIND_PASS` - service bind credentials
- `RDK_LDAP_USER_FILTER` - user filter, default `(uid=%s)`
- `RDK_LDAP_STARTTLS` - `true|false`
- `RDK_LDAP_INSECURE` - skip TLS verify (development only)
- `RDK_SESSION_SECRET` - session signing secret
- `RDK_ADMIN_USER` / `RDK_ADMIN_PASS` - local fallback when LDAP is not configured

## Security and Operations

- Bind management interfaces to trusted addresses (`127.0.0.1` or internal network).
- Apply firewall rules for flow collectors (UDP 2055/4739/6343 as applicable).
- Use SNMPv3 in production environments where possible.
- Run capture agents with least privilege required for packet access.
- Integrate TLS/reverse proxy for external API exposure.

## Roadmap

- NetFlow v9 and IPFIX template parser
- sFlow decoder
- NATS transport (`rdknats`) for internal event bus
- goBGP integration (`rdkbgp`) for routing intelligence
- Persistent time-series/storage backend
- Flow enrichment (GeoIP, ASN, reputation, interface mapping)
- DDoS/botnet/anomaly detection engine
- Multi-tenant RBAC and audit logs

## License

Define project license before public release (recommended: Apache-2.0 or MIT).
