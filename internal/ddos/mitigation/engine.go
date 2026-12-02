package mitigation

import (
	"sync"
	"time"

	"rdkflow/internal/model"
)

type Engine struct {
	mu            sync.RWMutex
	enabled       bool
	mode          string // detection_only, dry_run, active
	mitigations   map[string]*model.MitigationStatus
	policies      []Policy
	approver      string
}

type Policy struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Enabled     bool      `json:"enabled"`
	Action      string    `json:"action"` // flowspec, rtbh, acl, firewall
	Target      string    `json:"target"`
	AutoApprove bool      `json:"auto_approve"`
	ExpiresIn   int       `json:"expires_in"` // seconds
}

func New() *Engine {
	return &Engine{
		enabled:  false,
		mode:     "detection_only",
		mitigations: map[string]*model.MitigationStatus{},
	}
}

func (e *Engine) Enable() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.enabled = true
}

func (e *Engine) Disable() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.enabled = false
}

func (e *Engine) SetMode(mode string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.mode = mode
}

func (e *Engine) IsEnabled() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.enabled
}

func (e *Engine) Mode() string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.mode
}

func (e *Engine) Propose(incidentID, target, action string) *model.MitigationStatus {
	e.mu.Lock()
	defer e.mu.Unlock()

	id := "mitigation-" + newID()
	now := time.Now().UTC()

	ms := &model.MitigationStatus{
		Enabled:  true,
		Mode:     e.mode,
		Action:   action,
		Target:   target,
		Approved: e.mode == "active" || e.autoApprove(action),
	}
	if ms.Approved {
		ms.Approved = true
		ms.Approver = e.approver
		ms.ApprovedAt = now
		ms.ExecutedAt = now
	}
	if e.mode != "detection_only" {
		expires := now.Add(time.Duration(3600) * time.Second)
		ms.ExpiresAt = expires
	}

	e.mitigations[id] = ms
	return ms
}

func (e *Engine) Approve(id, approver string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()

	ms, ok := e.mitigations[id]
	if !ok {
		return false
	}

	ms.Approved = true
	ms.Approver = approver
	ms.ApprovedAt = time.Now().UTC()
	ms.ExecutedAt = time.Now().UTC()
	return true
}

func (e *Engine) Rollback(id string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()

	ms, ok := e.mitigations[id]
	if !ok {
		return false
	}

	ms.RolledBack = true
	ms.RolledBackAt = time.Now().UTC()
	ms.Enabled = false
	return true
}

func (e *Engine) List() []model.MitigationStatus {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]model.MitigationStatus, 0, len(e.mitigations))
	for _, ms := range e.mitigations {
		out = append(out, *ms)
	}
	return out
}

func (e *Engine) autoApprove(action string) bool {
	// Auto-approve only non-disruptive actions in dry_run mode
	return e.mode == "dry_run" && (action == "flowspec" || action == "acl")
}

func newID() string {
	return time.Now().UTC().Format("20060102150405.000000000")
}
