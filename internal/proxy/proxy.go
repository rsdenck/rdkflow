package proxy

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"rdkflow/internal/proxy/analytics"
	"rdkflow/internal/proxy/config"
	"rdkflow/internal/proxy/health"
	"rdkflow/internal/proxy/security"
	ptls "rdkflow/internal/proxy/tls"
	"rdkflow/internal/proxy/upstream"
)

type Proxy struct {
	cfg       *config.Config
	upstreams *upstream.Manager
	health    *health.Manager
	tlsMgr    *ptls.Manager
	secMgr    *security.Manager
	analytics *analytics.Manager
	server    *http.Server
	mu        sync.RWMutex
	running   bool
}

func New(cfg *config.Config) *Proxy {
	return &Proxy{
		cfg:       cfg,
		upstreams: upstream.NewManager(),
		health:    health.NewManager(),
		tlsMgr:    ptls.NewManager(),
		secMgr:    security.NewManager(),
		analytics: analytics.NewManager(),
	}
}

func (p *Proxy) Start() error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.running {
		return fmt.Errorf("proxy já está em execução")
	}

	for _, u := range p.cfg.Upstreams {
		p.upstreams.Add(u.Name, u.URL, u.Weight, u.MaxConns)
	}

	if p.cfg.HealthCheck.Enabled {
		p.health.Start(p.upstreams, p.cfg.HealthCheck.Interval)
	}

	if p.cfg.TLS.Enabled {
		if err := p.tlsMgr.LoadCertificates(p.cfg.TLS.CertDir); err != nil {
			return fmt.Errorf("erro ao carregar certificados TLS: %v", err)
		}
	}

	secRules := make([]security.Rule, len(p.cfg.Security.Rules))
	for i, r := range p.cfg.Security.Rules {
		secRules[i] = security.Rule{
			ID:      r.ID,
			Type:    r.Type,
			Value:   r.Value,
			Limit:   r.Limit,
			Window:  r.Window,
			Action:  r.Action,
		}
	}
	p.secMgr.LoadRules(secRules)

	p.analytics.Start()

	mux := http.NewServeMux()
	mux.HandleFunc("/", p.handleRequest)
	mux.HandleFunc("/health", p.handleHealth)
	mux.HandleFunc("/api/v1/proxy/stats", p.handleStats)
	mux.HandleFunc("/api/v1/proxy/upstreams", p.handleUpstreams)
	mux.HandleFunc("/api/v1/proxy/analytics", p.handleAnalytics)

	tlsConfig := &tls.Config{}
	if p.cfg.TLS.Enabled {
		certs := p.tlsMgr.GetCertificates()
		if len(certs) > 0 {
			tlsConfig.Certificates = certs
		}
	}

	p.server = &http.Server{
		Addr:         p.cfg.ListenAddr,
		Handler:      p.securityMiddleware(mux),
		TLSConfig:    tlsConfig,
		ReadTimeout:  p.cfg.ReadTimeout,
		WriteTimeout: p.cfg.WriteTimeout,
		IdleTimeout:  p.cfg.IdleTimeout,
	}

	p.running = true

	go func() {
		var err error
		if p.cfg.TLS.Enabled && p.cfg.TLS.AutoCert {
			err = p.server.ListenAndServeTLS("", "")
		} else {
			err = p.server.ListenAndServe()
		}
		if err != nil && err != http.ErrServerClosed {
			log.Printf("Erro no servidor: %v", err)
		}
	}()

	log.Printf("rdkproxy escutando em %s", p.cfg.ListenAddr)
	return nil
}

func (p *Proxy) Stop() error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if !p.running {
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := p.server.Shutdown(ctx); err != nil {
		return err
	}

	p.analytics.Stop()
	p.running = false
	log.Printf("rdkproxy parado")
	return nil
}

func (p *Proxy) securityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !p.secMgr.Allow(r) {
			p.analytics.RecordBlocked(r)
			http.Error(w, "Acesso negado", http.StatusForbidden)
			return
		}

		start := time.Now()
		next.ServeHTTP(w, r)
		duration := time.Since(start)

		p.analytics.RecordRequest(r, duration, 0)
	})
}

func (p *Proxy) handleRequest(w http.ResponseWriter, r *http.Request) {
	start := time.Now()

	upstream := p.selectUpstream(r)
	if upstream == nil {
		http.Error(w, "Nenhum upstream disponível", http.StatusServiceUnavailable)
		p.analytics.RecordBlocked(r)
		return
	}

	err := p.proxyRequest(w, r, upstream)
	if err != nil {
		log.Printf("Erro no proxy: %v", err)
		http.Error(w, "Erro interno", http.StatusBadGateway)
		p.analytics.RecordError(r, err)
		return
	}

	duration := time.Since(start)
	p.analytics.RecordRequest(r, duration, 200)
}

func (p *Proxy) selectUpstream(r *http.Request) *upstream.Upstream {
	host := r.Host
	if idx := strings.LastIndex(host, ":"); idx > 0 {
		host = host[:idx]
	}

	for _, u := range p.upstreams.List() {
		if u.Name == host || strings.Contains(u.URL, host) {
			if p.health.IsHealthy(u.Name) {
				return u
			}
		}
	}

	for _, u := range p.upstreams.List() {
		if p.health.IsHealthy(u.Name) {
			return u
		}
	}

	return nil
}

func (p *Proxy) proxyRequest(w http.ResponseWriter, r *http.Request, upstream *upstream.Upstream) error {
	targetURL, err := url.Parse(upstream.URL)
	if err != nil {
		return err
	}

	req, err := http.NewRequest(r.Method, targetURL.String()+r.URL.RequestURI(), r.Body)
	if err != nil {
		return err
	}
	req.Header = r.Header.Clone()
	req.Header.Set("X-Forwarded-For", r.RemoteAddr)
	req.Header.Set("X-Forwarded-Proto", "http")
	if r.TLS != nil {
		req.Header.Set("X-Forwarded-Proto", "https")
	}
	req.Host = r.Host

	client := &http.Client{
		Timeout: p.cfg.UpstreamTimeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: p.cfg.TLS.InsecureSkipVerify,
			},
		},
	}

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	for k, v := range resp.Header {
		w.Header()[k] = v
	}
	w.WriteHeader(resp.StatusCode)
	_, err = io.Copy(w, resp.Body)
	return err
}

func (p *Proxy) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	health := p.health.Status()
	json.NewEncoder(w).Encode(map[string]interface{}{
		"ok":       true,
		"upstreams": health,
	})
}

func (p *Proxy) handleStats(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	stats := p.analytics.Snapshot()
	json.NewEncoder(w).Encode(map[string]interface{}{
		"ok":      true,
		"stats":   stats,
		"running": p.running,
	})
}

func (p *Proxy) handleUpstreams(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	upstreams := p.upstreams.List()
	json.NewEncoder(w).Encode(map[string]interface{}{
		"ok":         true,
		"upstreams": upstreams,
	})
}

func (p *Proxy) handleAnalytics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	analytics := p.analytics.Snapshot()
	json.NewEncoder(w).Encode(map[string]interface{}{
		"ok":        true,
		"analytics": analytics,
	})
}
