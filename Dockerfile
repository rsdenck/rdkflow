# syntax=docker/dockerfile:1
FROM golang:1.26-alpine AS builder
WORKDIR /src
RUN apk add --no-cache gcc musl-dev libpcap-dev linux-headers
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=1 go build -o /bin/rdkflowd ./cmd/rdkflowd
RUN CGO_ENABLED=1 go build -o /bin/rdkipfixd ./cmd/rdkipfixd
RUN CGO_ENABLED=1 go build -o /bin/rdksnmpd ./cmd/rdksnmpd
RUN CGO_ENABLED=1 go build -o /bin/rdkpcapd ./cmd/rdkpcapd
RUN CGO_ENABLED=1 go build -o /bin/rdkprobe ./cmd/rdkprobe
RUN CGO_ENABLED=1 go build -o /bin/rdkbgp ./cmd/rdkbgp
RUN CGO_ENABLED=1 go build -o /bin/rdkproxy ./cmd/rdkproxy
RUN CGO_ENABLED=1 go build -o /bin/rdkddos ./cmd/rdkddos

FROM alpine:3.20
RUN apk add --no-cache ca-certificates tzdata snmp
WORKDIR /app
COPY --from=builder /bin/rdkflowd /bin/rdkipfixd /bin/rdksnmpd /bin/rdkpcapd /bin/rdkprobe /bin/rdkbgp /bin/rdkproxy /bin/rdkddos /usr/local/bin/
COPY configs/ /app/configs/
EXPOSE 9500 2055/udp 4739/udp 6343/udp 9502 9503 9504 9505 9506 8080
ENV RDKFLOW_ADDR=:9500
ENV RDKIPFIX_LISTEN=:2055,:4739,:6343
ENV RDKFLOW_ENDPOINT=http://127.0.0.1:9500/api/ingest/flow
ENV RDKIPFIX_STATS_ADDR=127.0.0.1:9502
ENV RDKSNMP_TARGET=127.0.0.1
ENV RDKSNMP_COMMUNITY=public
ENV RDKPCAP_IFACE=eth0
ENV RDKPROBE_ADDR=:9503
ENV RDKPROXY_ADDR=:8080
ENV RDKBGP_ADDR=:9504
ENV RDKDDOS_ADDR=:9506
ENV RDK_SESSION_SECRET=change-me-in-production
CMD ["/usr/local/bin/rdkflowd"]
