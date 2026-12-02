package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"time"
)

type Result struct {
	Target     string    `json:"target"`
	Type       string    `json:"type"`
	Success    bool      `json:"success"`
	Latency    float64   `json:"latency_ms"`
	Error      string    `json:"error,omitempty"`
	Timestamp  time.Time `json:"timestamp"`
	Port       uint16    `json:"port,omitempty"`
	StatusCode int       `json:"status_code,omitempty"`
}

type Probe struct {
	timeout time.Duration
}

func New() *Probe { return &Probe{timeout: 5 * time.Second} }

func (p *Probe) SetTimeout(d time.Duration) { p.timeout = d }

func (p *Probe) ICMP(target string) Result {
	start := time.Now()
	conn, err := net.DialTimeout("ip4:icmp", target, p.timeout)
	latency := float64(time.Since(start).Nanoseconds()) / 1e6
	r := Result{Target: target, Type: "icmp", Latency: latency, Timestamp: time.Now().UTC()}
	if err != nil {
		r.Success = false
		r.Error = err.Error()
		return r
	}
	conn.Close()
	r.Success = true
	return r
}

func (p *Probe) TCP(target string, port uint16) Result {
	start := time.Now()
	addr := net.JoinHostPort(target, itoa(int(port)))
	conn, err := net.DialTimeout("tcp", addr, p.timeout)
	latency := float64(time.Since(start).Nanoseconds()) / 1e6
	r := Result{Target: target, Type: "tcp", Port: port, Latency: latency, Timestamp: time.Now().UTC()}
	if err != nil {
		r.Success = false
		r.Error = err.Error()
		return r
	}
	conn.Close()
	r.Success = true
	return r
}

func (p *Probe) DNS(target string) Result {
	start := time.Now()
	r := Result{Target: target, Type: "dns", Timestamp: time.Now().UTC()}
	resolver := &net.Resolver{}
	ctx, cancel := context.WithTimeout(context.Background(), p.timeout)
	defer cancel()
	_, err := resolver.LookupHost(ctx, target)
	latency := float64(time.Since(start).Nanoseconds()) / 1e6
	r.Latency = latency
	if err != nil {
		r.Success = false
		r.Error = err.Error()
		return r
	}
	r.Success = true
	return r
}

func (p *Probe) HTTP(url string) Result {
	start := time.Now()
	r := Result{Target: url, Type: "http", Timestamp: time.Now().UTC()}
	client := &http.Client{Timeout: p.timeout, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	resp, err := client.Get(url)
	latency := float64(time.Since(start).Nanoseconds()) / 1e6
	r.Latency = latency
	r.StatusCode = 0
	if err != nil {
		r.Success = false
		r.Error = err.Error()
		return r
	}
	defer resp.Body.Close()
	r.StatusCode = resp.StatusCode
	r.Success = resp.StatusCode < 400
	if !r.Success {
		r.Error = resp.Status
	}
	return r
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}

var ErrTimeout = errors.New("timeout")
