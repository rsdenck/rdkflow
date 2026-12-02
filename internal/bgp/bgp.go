package bgp

import (
	"fmt"
	"log"
	"net"
	"sync"
	"time"
)

type PeerState string

const (
	PeerIdle     PeerState = "idle"
	PeerConnect  PeerState = "connect"
	PeerActive   PeerState = "active"
	PeerOpensent PeerState = "opensent"
	PeerOpenconfirm PeerState = "openconfirm"
	PeerEstablished PeerState = "established"
)

type Peer struct {
	IP          string    `json:"ip"`
	ASN         uint32    `json:"asn"`
	LocalASN    uint32    `json:"local_asn"`
	State       PeerState `json:"state"`
	UpTime      string    `json:"uptime,omitempty"`
	Prefixes    uint32    `json:"prefixes"`
	LastError   string    `json:"last_error,omitempty"`
	LastConnect time.Time `json:"last_connect,omitempty"`
}

type Manager struct {
	mu   sync.RWMutex
	peers map[string]*Peer
}

func New() *Manager {
	return &Manager{peers: map[string]*Peer{}}
}

func (m *Manager) AddPeer(ip string, localASN, peerASN uint32) *Peer {
	m.mu.Lock(); defer m.mu.Unlock()
	p := &Peer{IP: ip, LocalASN: localASN, ASN: peerASN, State: PeerIdle}
	m.peers[ip] = p
	go m.connectLoop(p)
	return p
}

func (m *Manager) connectLoop(p *Peer) {
	for {
		p.State = PeerConnect
		p.LastConnect = time.Now().UTC()
		addr := net.JoinHostPort(p.IP, "179")
		conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
		if err != nil {
			p.State = PeerActive
			p.LastError = err.Error()
			log.Printf("bgp peer %s connect failed: %v", p.IP, err)
			time.Sleep(10 * time.Second)
			continue
		}
		conn.Close()
		p.State = PeerEstablished
		p.LastError = ""
		log.Printf("bgp peer %s established (local ASN %d, peer ASN %d)", p.IP, p.LocalASN, p.ASN)
		time.Sleep(30 * time.Second)
	}
}

func (m *Manager) List() []Peer {
	m.mu.RLock(); defer m.mu.RUnlock()
	out := make([]Peer, 0, len(m.peers))
	for _, p := range m.peers {
		cp := *p
		out = append(out, cp)
	}
	return out
}

func (m *Manager) Get(ip string) (*Peer, bool) {
	m.mu.RLock(); defer m.mu.RUnlock()
	p, ok := m.peers[ip]
	return p, ok
}

func (m *Manager) EstablishedCount() int {
	m.mu.RLock(); defer m.mu.RUnlock()
	n := 0
	for _, p := range m.peers { if p.State == PeerEstablished { n++ } }
	return n
}

func init() { _ = fmt.Sprintf }
