package rbac

import (
	"net/http"
	"sync"
)

type Role string

const (
	RoleAdmin     Role = "admin"
	RoleOperator  Role = "operator"
	RoleReadOnly  Role = "reader"
)

type Permission string

const (
	PermViewDashboard Permission = "dashboard:view"
	PermViewFlows     Permission = "flows:view"
	PermViewSNMP      Permission = "snmp:view"
	PermViewAlerts    Permission = "alerts:view"
	PermViewBGP       Permission = "bgp:view"
	PermViewProbes    Permission = "probes:view"
	PermManageAlerts  Permission = "alerts:manage"
	PermManageDevices Permission = "devices:manage"
	PermViewDDoS      Permission = "ddos:view"
	PermAdmin         Permission = "admin:*"
)

var rolePerms = map[Role]map[Permission]bool{
	RoleAdmin: {
		PermViewDashboard: true, PermViewFlows: true, PermViewSNMP: true,
		PermViewAlerts: true, PermViewBGP: true, PermViewProbes: true,
		PermViewDDoS: true, PermManageAlerts: true, PermManageDevices: true, PermAdmin: true,
	},
	RoleOperator: {
		PermViewDashboard: true, PermViewFlows: true, PermViewSNMP: true,
		PermViewAlerts: true, PermViewBGP: true, PermViewProbes: true,
		PermViewDDoS: true, PermManageAlerts: true,
	},
	RoleReadOnly: {
		PermViewDashboard: true, PermViewFlows: true, PermViewSNMP: true,
		PermViewAlerts: true, PermViewBGP: true, PermViewProbes: true,
		PermViewDDoS: true,
	},
}

type User struct {
	Username string `json:"username"`
	Name     string `json:"name"`
	Role     Role   `json:"role"`
}

type Manager struct {
	mu    sync.RWMutex
	users map[string]*User
}

func New() *Manager {
	m := &Manager{users: map[string]*User{}}
	m.users["admin"] = &User{Username: "admin", Name: "Administrador", Role: RoleAdmin}
	return m
}

func (m *Manager) Get(username string) (*User, bool) {
	m.mu.RLock(); defer m.mu.RUnlock()
	u, ok := m.users[username]
	return u, ok
}

func (m *Manager) Set(u *User) {
	m.mu.Lock(); defer m.mu.Unlock()
	m.users[u.Username] = u
}

func (m *Manager) Delete(username string) {
	m.mu.Lock(); defer m.mu.Unlock()
	delete(m.users, username)
}

func (m *Manager) List() []*User {
	m.mu.RLock(); defer m.mu.RUnlock()
	out := make([]*User, 0, len(m.users))
	for _, u := range m.users {
		cp := *u
		out = append(out, &cp)
	}
	return out
}

func (m *Manager) HasPerm(u *User, p Permission) bool {
	if u == nil { return false }
	if u.Role == RoleAdmin { return true }
	m.mu.RLock(); defer m.mu.RUnlock()
	perms, ok := rolePerms[u.Role]
	if !ok { return false }
	return perms[p]
}

func RequirePerm(next http.HandlerFunc, p Permission, mgr *Manager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, ok := AuthFromRequest(r)
		if !ok { http.Error(w, "unauthorized", 401); return }
		u := &User{Username: sess.Username, Name: sess.Name, Role: sess.Role}
		if !mgr.HasPerm(u, p) { http.Error(w, "forbidden", 403); return }
		next(w, r)
	}
}

type Session struct {
	Username string `json:"u"`
	Name     string `json:"n"`
	Role     Role   `json:"r"`
}

// AuthFromRequest is set by the main package to resolve sessions.
var AuthFromRequest = func(r *http.Request) (*Session, bool) { return nil, false }


