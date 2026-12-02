package alert

import (
	"bytes"
	"encoding/json"
	"log"
	"net/http"
	"net/smtp"
	"strconv"
	"sync"
	"time"

	"rdkflow/internal/model"
)

type Rule struct {
	ID        string        `json:"id"`
	Name      string        `json:"name"`
	Kind      string        `json:"kind"`
	Field     string        `json:"field"`
	Operator  string        `json:"operator"`
	Threshold float64       `json:"threshold"`
	For       time.Duration `json:"for"`
	Severity  string        `json:"severity"`
	Enabled   bool          `json:"enabled"`
}

type Alert struct {
	ID        string     `json:"id"`
	Timestamp time.Time  `json:"timestamp"`
	RuleID    string     `json:"rule_id"`
	RuleName  string     `json:"rule_name"`
	Severity  string     `json:"severity"`
	Message   string     `json:"message"`
	Value     float64    `json:"value"`
	Threshold float64    `json:"threshold"`
	Source    string     `json:"source"`
	Resolved  bool       `json:"resolved"`
}

type Engine struct {
	mu         sync.Mutex
	rules      map[string]Rule
	active     map[string]*Alert
	state      map[string]alertState
	emit       func(Alert)
	webhookURL string
	smtpHost   string
	smtpPort   int
	smtpUser   string
	smtpPass   string
	smtpFrom   string
	smtpTo     string
}

func (e *Engine) SetWebhook(url string) { e.webhookURL = url }

func (e *Engine) SetSMTP(host, port, user, pass, from, to string) {
	e.smtpHost = host
	if p, err := strconv.Atoi(port); err == nil { e.smtpPort = p }
	e.smtpUser = user
	e.smtpPass = pass
	e.smtpFrom = from
	e.smtpTo = to
}

type alertState struct {
	since time.Time
	value float64
	count int
}

func New() *Engine {
	return &Engine{rules: map[string]Rule{}, active: map[string]*Alert{}, state: map[string]alertState{}}
}

func (e *Engine) SetEmit(emit func(Alert)) { e.emit = emit }

func (e *Engine) AddRule(r Rule) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if r.ID == "" {
		r.ID = "rule-" + time.Now().UTC().Format("20060102150405")
	}
	if r.Severity == "" {
		r.Severity = "warning"
	}
	r.Enabled = true
	e.rules[r.ID] = r
	log.Printf("alert rule added: %s (%s)", r.ID, r.Name)
}

func (e *Engine) Evaluate(metric string, value float64, source string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now().UTC()
	for _, r := range e.rules {
		if !r.Enabled {
			continue
		}
		if r.Field != "" && r.Field != metric {
			continue
		}
		if r.Kind == "bandwidth" && metric != "bytes_rate" && metric != "bps" {
			continue
		}
		fire := false
		switch r.Operator {
		case "gt":
			fire = value > r.Threshold
		case "lt":
			fire = value < r.Threshold
		}
		st, hav := e.state[r.ID]
		if fire {
			if !hav {
				st = alertState{since: now, value: value, count: 1}
			} else {
				st.count++
				st.value = value
			}
			if st.count >= 1 && now.Sub(st.since) >= r.For {
				e.fire(r, st, source, now)
			}
			e.state[r.ID] = st
		} else {
			if hav {
				delete(e.state, r.ID)
				if a, ok := e.active[r.ID]; ok && !a.Resolved {
					a.Resolved = true
					a.Timestamp = now
					a.Message = "resolved: " + a.Message
					if e.emit != nil {
						e.emit(*a)
					}
					delete(e.active, r.ID)
				}
			}
		}
	}
}

func (e *Engine) fire(r Rule, st alertState, source string, now time.Time) {
	if a, ok := e.active[r.ID]; ok && !a.Resolved {
		a.Value = st.value
		a.Timestamp = now
		if e.emit != nil {
			e.emit(*a)
		}
		return
	}
	id := "alert-" + time.Now().UTC().Format("20060102150405.000000000")
	a := Alert{ID: id, Timestamp: now, RuleID: r.ID, RuleName: r.Name, Severity: r.Severity,
		Message: r.Name + " exceeded threshold (" + r.Operator + " " + strconv.FormatFloat(r.Threshold, 'f', 2, 64) + ")", Value: st.value, Threshold: r.Threshold, Source: source}
	e.active[r.ID] = &a
	log.Printf("ALERT %s: %s value=%v threshold=%v source=%s", r.Severity, r.Name, st.value, r.Threshold, source)
	if e.emit != nil {
		e.emit(a)
	}
	if e.webhookURL != "" {
		go e.sendWebhook(a)
	}
	if e.smtpHost != "" && e.smtpTo != "" {
		go e.sendEmail(a)
	}
}

func (e *Engine) Active() []Alert {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]Alert, 0, len(e.active))
	for _, a := range e.active {
		cp := *a
		out = append(out, cp)
	}
	return out
}

func (e *Engine) Rules() []Rule {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]Rule, 0, len(e.rules))
	for _, r := range e.rules {
		out = append(out, r)
	}
	return out
}

func (e *Engine) sendWebhook(a Alert) {
	payload := map[string]any{
		"id":        a.ID,
		"timestamp": a.Timestamp.UTC().Format(time.RFC3339),
		"rule_id":   a.RuleID,
		"rule_name": a.RuleName,
		"severity":  a.Severity,
		"message":   a.Message,
		"value":     a.Value,
		"threshold": a.Threshold,
		"source":    a.Source,
		"resolved":  a.Resolved,
	}
	b, err := json.Marshal(payload)
	if err != nil { log.Printf("webhook marshal: %v", err); return }
	req, err := http.NewRequest("POST", e.webhookURL, bytes.NewReader(b))
	if err != nil { log.Printf("webhook req: %v", err); return }
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil { log.Printf("webhook post: %v", err); return }
	defer resp.Body.Close()
	if resp.StatusCode >= 300 { log.Printf("webhook status: %s", resp.Status) }
}

func (e *Engine) sendEmail(a Alert) {
	auth := smtp.PlainAuth("", e.smtpUser, e.smtpPass, e.smtpHost)
	subject := "Subject: [rdkFlow] " + a.Severity + ": " + a.RuleName + "\n"
	body := "Alert: " + a.RuleName + "\nSeverity: " + a.Severity + "\nMessage: " + a.Message + "\nValue: " + strconv.FormatFloat(a.Value, 'f', 2, 64) + "\nThreshold: " + strconv.FormatFloat(a.Threshold, 'f', 2, 64) + "\nSource: " + a.Source + "\nTime: " + a.Timestamp.UTC().Format(time.RFC3339) + "\nResolved: " + strconv.FormatBool(a.Resolved) + "\n"
	msg := []byte(subject + "\n" + body)
	addr := e.smtpHost + ":" + strconv.Itoa(e.smtpPort)
	if err := smtp.SendMail(addr, auth, e.smtpFrom, []string{e.smtpTo}, msg); err != nil {
		log.Printf("smtp send: %v", err)
	}
}

func init() { _ = model.Flow{} }
