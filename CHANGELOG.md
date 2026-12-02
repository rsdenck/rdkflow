# Changelog

All notable changes to this project are documented in this file.

## [4.1.0] - 2026-12-02

### Added - rdkDDoS Module
- internal/ddos/engine/ - Engine principal, pipeline, lifecycle, scheduler, worker
- internal/ddos/detection/ - Detectores: volumetric, protocol, behavioral, amplification, icmp_flood, tcp_syn, ewma, util
- internal/ddos/baseline/ - Gerenciador de linhas de base com EWMA e coleta de amostras
- internal/ddos/classification/ - Classificador de ataques com severidade e confiança
- internal/ddos/incidents/ - Gerenciamento de ciclo de vida de incidentes (detected, investigating, confirmed, mitigating, resolved, false_positive, etc.)
- internal/ddos/mitigation/ - Engine de mitigação com dry_run, aprovação, rollback
- internal/ddos/integrations/ - Integrações preparadas para netflow, ipfix, sflow, snmp, bgp
- internal/ddos/storage/ - Repositórios preparados para clickhouse, postgres
- internal/ddos/api/ - Handlers REST: /api/v1/ddos/status, /overview, /detections, /incidents, /analytics, /policies
- internal/ddos/telemetry/ - Eventos, logging estruturado, métricas Prometheus

### Added - rdkProxy Module
- cmd/rdkproxy/ - Proxy reverso em Go puro
- internal/proxy/ - Core do proxy, configuração, upstreams, health checks, TLS, segurança, analytics
- Suporte a múltiplos upstreams, health checks automáticos, regras de segurança/rate-limit
- API REST: /api/v1/proxy/stats, /api/v1/proxy/upstreams, /api/v1/proxy/analytics
- Docker-ready, configurável via arquivo JSON

### Added - Frontend DDoS (Apache Echarts)
- Páginas: DDoS Overview, Live Detection, Active Incidents, Attack Analysis, Source Intelligence, Target Analysis, Traffic Anomalies, Mitigation Center, Detection Policies, Incident History
- Gráficos Echarts: detecções por tipo/sevêrity, timeline de ataques, distribuição por ASN, protocolos
- Navegação Security Intelligence no sidebar
- RBAC: permissão ddos:view para admin/operator/reader

### Changed
- rdkflowd: integração do motor DDoS, rotas /api/v1/ddos/*, páginas DDoS no shell
- Todos os binários recompilados e serviços systemd criados para rdkproxy e rdkddos

## [4.0.0] - 2026-12-02

### Major Release - rdkFlow Complete Platform

Final delivery of the complete Network Intelligence & Flow Analytics platform:

**Core Engine (Go):**
- rdkflowd: Central API, UI, aggregation, RBAC auth, LDAP login, ClickHouse sink, NATS publish, Prometheus /metrics, /ready, /version, /backup
- rdkipfixd: NetFlow v5/v9, IPFIX, sFlow v5 collectors (multi-port UDP :2055/:4739/:6343), template cache with TTL, exporter stats
- rdksnmpd: SNMPv2c polling with gosnmp, 32/64-bit counter rollover, bps/pps/utilization
- rdkpcapd: libpcap/gopacket packet capture with batched ingestion
- rdkprobe: Active ICMP/TCP/DNS/HTTP measurements with latency
- rdkbgp: BGP peer management, TCP:179 connection loop, state machine

**Frontend (Go templates + HTMX + Tailwind + ECharts, zero emojis, Iconify icons):**
- Login (rdkldap), Overview (KPIs + 3 charts), Flows (paginated + CSV), SNMP, Alerts (ack/resolve), Users (RBAC)
- Data Explorer (filter/group/paginate/CSV), Exporters, Devices, BGP, Conversations, Traffic Matrix, Applications
- Time range selectors (1h/6h/24h/7d) on all analytics pages

**Engineering:**
- Unit + integration + race tests for all protocol decoders
- Benchmarks: NFv5 ~50k f/s, NFv9/IPFIX ~700k f/s, sFlow ~3M f/s
- GitHub Actions CI pipeline
- Dockerfile + docker-compose.yml for all 6 services
- install.sh automated installer
- CHANGELOG, VERSION, docs/FRONTEND_DESIGN_SYSTEM.md, docs/IMPLEMENTATION_STATUS.md

**Security:**
- All .env files removed from git history (filter-branch), .gitignore + .env.example
- RBAC: admin/operator/reader roles with granular permissions
- Session auth with signed cookies, LDAP group-to-role mapping
- Alert webhook + SMTP notifications

## [3.9.0] - 2026-12-02

### Added
- Applications page: ECharts bar chart, time range selector, CSV export.
- /api/applications supports format=csv.

## [3.8.0] - 2026-12-02

### Added
- Traffic Matrix page (frontend) with time range selector and CSV export.
- /api/conversations supports format=csv.
- /conversations CSV export includes source, destination, bytes, packets, flows, avg_pkt_size.

## [3.7.0] - 2026-12-02

### Added
- Devices page: time range selector, CSV export button.
- /api/snmp supports minutes and format=csv parameters.
- SNMP model: added Unit field.
- Store.SNMPByTime method.

## [3.6.0] - 2026-12-02

### Added
- Data Explorer: results table, pagination, CSV export.
- Security: removed all .env files from git history (filter-branch), added .gitignore and .env.example.

## [3.5.0] - 2026-12-02

### Added
- Probes page: time range selector (1h, 6h, 24h, 7d).
- /api/probes supports minutes parameter for time-filtered queries.
- Store.ProbesByTime method.

## [3.4.0] - 2026-12-02

### Added
- Alerts page: CSV export button.
- Alerts CSV export uses time range selector.

## [3.3.0] - 2026-12-02

### Added
- /api/alerts CSV export (?format=csv).
- Alert model: added RuleName, Value, Threshold fields.

## [3.2.0] - 2026-12-02

### Added
- Alerts page: time range selector (1h, 6h, 24h, 7d).
- /api/alerts supports minutes parameter for time-filtered queries.
- Store.AlertsByTime method.

## [3.1.0] - 2026-12-02

### Added
- Flows page: time range selector (1h, 6h, 24h, 7d).
- /api/flows supports minutes parameter for time-filtered queries.
- Store.FlowsByTime method.

## [3.0.0] - 2026-12-02

### Added
- Flows page: CSV export button.
- Major milestone: rdkFlow v3.0.0 - complete flow analytics platform with 11 frontend pages, 6 Go services, RBAC auth, LDAP login, DDoS detection, Docker/deployment, backup/export, benchmarks, CI.

## [2.9.0] - 2026-12-02

### Added
- /api/flows CSV export (?format=csv).
- itoaU16 helper function.

## [2.8.0] - 2026-12-02

### Added
- Overview dashboard: time range selector (1h, 6h, 24h, 7d) applied to all charts and KPIs.
- Refresh button loads all charts at once.

## [2.7.0] - 2026-12-02

### Added
- Overview dashboard: Recent alerts panel showing active alerts.
- Real-time alert display with severity colors.

## [2.6.0] - 2026-12-02

### Added
- Alerts page: "Resolver" button per alert, calls /api/alerts/{id}/ack.
- Frontend ackAlert() JavaScript function.

## [2.5.0] - 2026-12-02

### Added
- Alert acknowledge/resolution: /api/alerts/{id}/ack endpoint.
- Alert model: added Resolved field.
- Store.ResolveAlert method.

## [2.4.0] - 2026-12-02

### Added
- Overview dashboard: Flows per second (FPS) KPI card with real-time calculation.
- Overview: protocol pie chart now loads real data from /api/aggregate.

## [2.3.0] - 2026-12-02

### Added
- /api/backup endpoint: full state export (flows, snmp, alerts, probes, stats) as JSON for backup/restore.

## [2.2.0] - 2026-12-02

### Added
- Data Explorer: offset-based pagination (/api/explore?offset=&limit=).
- Store.Explore supports offset parameter.
- Pagination metadata (offset, limit) in explore response.

## [2.1.0] - 2026-12-02

### Added
- Overview dashboard: protocol pie chart with real data from /api/aggregate.
- All 3 overview charts now display live backend data.

## [2.0.0] - 2026-12-02

### Added
- Overview dashboard: Top Talkers bar chart (ECharts), alongside timeseries and protocol pie charts.
- Dashboard now has 3 real-time charts with live data from backend APIs.

### Milestone
- rdkFlow v2.0.0: complete flow collector, SNMP engine, BGP intelligence, active probes, DDoS detection, RBAC auth, LDAP login, Docker/deployment, alert webhook+email, CSV export, benchmarks, CI, install.sh.

## [1.9.0] - 2026-12-02

### Added
- Enhanced /metrics: DDoS detections, probe results counters.
- Enhanced /ready: dependency health checks (rdkipfixd, rdkbgp).
- RDKIPFIX_STATS_URL and RDKBGP_STATS_URL env vars.

## [1.8.0] - 2026-12-02

### Added
- Data Explorer CSV export (/api/explore?format=csv).
- Store.Explore returns groups as []map[string]any for easier consumption.

## [1.7.0] - 2026-12-02

### Added
- Benchmarks for all protocol decoders (internal/collector/benchmark_test.go): NFv5, NFv9, IPFIX, sFlow.
- Performance: NFv5 ~50k flows/s, NFv9/IPFIX ~700k flows/s, sFlow ~3M flows/s.

## [1.6.0] - 2026-12-02

### Added
- DDoS/anomaly detection engine (internal/ddos): UDP/TCP/ICMP flood detection, traffic amplification.
- /api/ddos/detections endpoint.
- DDoS evaluation integrated into flow ingestion pipeline.

## [1.5.0] - 2026-12-02

### Added
- Integration tests for all protocol decoders (NFv5 multi-record, NFv9 full cycle, IPFIX full cycle, template expiration, malformed packets).
- GitHub Actions CI workflow (.github/workflows/ci.yml): vet, test, test -race, build all binaries.
- Race-detector test coverage for collector package.

## [1.4.0] - 2026-12-02

### Added
- Alert email notifications via SMTP (RDK_ALERT_SMTP_* env vars), complementing webhook notifications.
- alert engine SetSMTP + sendEmail on alert fire/resolve.

## [1.3.0] - 2026-12-02

### Added
- Frontend pages: Exporters (stats table), Devices (SNMP inventory).
- Navigation entries for Exporters and Devices.

## [1.2.0] - 2026-12-02

### Added
- install.sh: automated installer (dependency detection, Go build, systemd units, service user, config).
- Operations doc: install/upgrade/uninstall procedure.

## [1.1.0] - 2026-12-02

### Added
- Analytics: /api/conversations (top source:dst conversations), /api/applications (top destination ports/apps).
- Frontend pages: Conversations, Applications.
- Navigation entries for Conversations and Applications.

## [0.10.0] - 2026-12-02

### Added
- Dockerfile (multi-stage, alpine) and docker-compose.yml for all 6 services (rdkflowd, rdkipfixd, rdksnmpd, rdkpcapd, rdkprobe, rdkbgp).
- Alert webhook notifications (RDK_ALERT_WEBHOOK_URL) in alert engine; POST JSON payload on alert fire/resolve.

## [0.9.0] - 2026-12-02

### Added
- rdkbgp (cmd/rdkbgp + internal/bgp): BGP peer management, TCP:179 connection loop, peer state machine (idle/connect/active/established), /api/bgp/peers, /api/bgp/peer, /api/bgp/stats.
- rdkbgp systemd service + configs/rdkbgp.env (RDKBGP_PEERS env).
- BGP page in frontend (peer table, stats, add peer).
- Proxy /api/bgp/peers and /api/bgp/stats in rdkflowd (RDKBGP_STATS_URL).
- /bgp route added to navigation (rbac.PermViewBGP).

## [0.8.0] - 2026-12-02

### Added
- ClickHouse schema auto-creation (EnsureSchema) via RDK_CLICKHOUSE_URL; MergeTree, partitioned, TTL 30d.
- ProbeResult model + store (AddProbeResult, Probes) with /api/probes endpoint.
- rdkprobe posts results to rdkflowd (/api/ingest/probe) via RDKFLOW_ENDPOINT.
- /api/ingest/probe handler in rdkflowd.

### Changed
- rdkprobe.env includes RDKFLOW_ENDPOINT.
- storage.ClickHouseSink exposes TableName().

## [0.7.0] - 2026-12-02

### Added
- RBAC (internal/rbac): papéis admin/operator/reader, permissões granulares, middleware requirePerm.
- Sessão com Role (auth.Session inclui Role).
- Gerenciamento de usuários via API: GET/PUT/DELETE /api/users/* (apenas admin).
- Páginas frontend: SNMP, Alertas (histórico + regras ativas), Usuários (RBAC), Probes (medições ativas).
- rdkprobe (cmd/rdkprobe + internal/probe): medições ativas ICMP, TCP, DNS, HTTP com latência.
- Proxy /api/probe/{kind} em rdkflowd encaminhando para rdkprobe (:9503).
- Serviço systemd rdkprobe.service + configs/rdkprobe.env.
- Navegação dinâmica filtrada por permissão do usuário logado.

### Changed
- main.go reescrito com renderPage, requireAuth, requirePerm, templates embed.
- Login mapeia grupos LDAP para papéis (admin/oper/reader).

## [0.6.0] - 2026-12-02

### Added
- Complete Go-first frontend (rdkFlow Console) per `pt/web.md`.
- Go `html/template` + `embed` for server-side rendered pages (no Node.js, no React/Vue).
- Tailwind CSS, Iconify icons (icones.js.org), Apache ECharts charts.
- Application shell: collapsible sidebar, topbar with user menu, main content.
- Pages: Login (rdkldap), Visão geral (Network Overview), Flows (paginated), Data Explorer.
- HTMX-ready partials: `/partial/overview`, `/partial/flows`, `/partial/explorer`.
- API pagination: `/api/flows?limit=&offset=` returns `count`.
- `/api/explore` filtered/grouped flow query endpoint.
- Design system doc: `docs/FRONTEND_DESIGN_SYSTEM.md`.
- Zero emojis in UI; icons only from Iconify.

## [0.5.0] - 2026-12-02

### Added
- `internal/snmp`: SNMP delta engine with 32/64-bit counter rollover, bps/pps/utilization calculation, IF-MIB discovery.
- `internal/alert`: alert engine with rules, thresholds, duration conditions, auto-resolution.
- Prometheus `/metrics`, `/ready`, `/version` endpoints in `rdkflowd`.
- `/api/timeseries` and `/api/toptalkers` historical aggregation endpoints.
- Full sFlow v5 decoder (flow + counter samples), J-Flow and NetStream protocol aliases.
- ClickHouse `EnsureSchema()` with MergeTree, partitioning, TTL.

### Changed
- `rdksnmpd` uses delta engine + gauges (ifSpeed/ifOperStatus).
- All remote versioning via `gh` (GitHub CLI) as user `rsdenck` / `piptr@protonmail.com`.

## [0.4.0] - 2026-12-02

### Added
- `internal/rdkldap`: LDAP authentication module (rdkldap) with configurable bind/search/user filter, StartTLS/insecure options.
- `internal/auth`: signed session cookie authentication.
- Login/logout web flow in `rdkflowd`; dashboard protected by session.
- Iconify icons (icones.js.org ecosystem) in frontend; no emojis in UI.
- Local admin fallback when LDAP is not configured (`RDK_ADMIN_USER`/`RDK_ADMIN_PASS`).

### Changed
- `/api/ingest/*` remains accessible from localhost for internal collectors; UI/API require session.
- Frontend updated with logout and icon-based navigation.

## [0.3.0] - 2026-12-02

### Added
- `internal/collector/collector.go`: unified collector with NFv5, NFv9, IPFIX, sFlow v5 parsing, template cache with TTL, and exporter statistics.
- Exporter stats endpoint in `rdkipfixd` (`RDKIPFIX_STATS_ADDR`, default `127.0.0.1:9502`) and proxy `/api/exporters` in `rdkflowd`.
- Batch flow ingestion endpoint `POST /api/ingest/flows` in `rdkflowd`.
- Optional ClickHouse sink (`RDK_CLICKHOUSE_URL`, `RDK_CLICKHOUSE_TABLE`) with batched JSONEachRow inserts.
- Collector unit tests for NFv9 and IPFIX template/data parsing.
- Normalized flow fields: `next_hop`, `input_if`, `output_if`, `tcp_flags`, `tos`, `src_as`, `dst_as`.

### Changed
- `rdkipfixd` refactored to use shared collector engine; multi-port listeners and exporter stats.
- `rdkpcapd` switched to batched ingest and persistent HTTP client to avoid ephemeral port exhaustion.

### Fixed
- rdkpcapd per-packet HTTP posting causing TIME_WAIT/ephemeral port exhaustion.

## [0.2.1] - 2026-12-02

### Added
- `internal/collector` package with testable NetFlow v5 parser.
- Unit tests for NetFlow v5 decoder (`internal/collector/netflow_v5_test.go`).
- `docs/IMPLEMENTATION_STATUS.md` tracking Phase 2 maturity.
- `CHANGELOG.md` and full project versioning.

### Changed
- `rdkipfixd` refactored to use shared `internal/model.Flow` and `internal/collector` parser.
- Multi-port collector config fixed (`RDKIPFIX_LISTEN=:2055,:4739,:6343`).

## [0.2.0] - 2026-12-02

### Added
- NetFlow v9 template-based parsing baseline in `rdkipfixd`.
- IPFIX (v10) template-based parsing baseline in `rdkipfixd`.
- sFlow v5 datagram detection baseline on UDP 6343.
- Multi-port collector listener support (`:2055,:4739,:6343`).
- Flow aggregation API endpoint: `GET /api/aggregate`.
- `rdksnmpd` migrated to `gosnmp` for native SNMP polling.
- Optional NATS publish hook in `rdkflowd` (`RDK_NATS_URL`).
- Deployment systemd units under `deploy/systemd/`.
- `Makefile` and `VERSION` file.

### Changed
- Store aggregation includes top source/destination/protocol/ports and totals.
- SELinux guidance: service binaries require appropriate execution context; permissive mode validated in development.

## [0.1.0] - 2026-12-02

### Added
- Initial RDKFLOW engine skeleton in Go.
- `rdkflowd`: API, in-memory store, dashboard, ingestion endpoints.
- `rdkipfixd`: NetFlow v5 UDP collector baseline.
- `rdksnmpd`: SNMP polling baseline.
- `rdkpcapd`: gopacket/libpcap capture agent baseline.
- Base README, config, and systemd service definitions.
