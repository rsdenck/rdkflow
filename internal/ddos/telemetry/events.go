package telemetry

import (
	"log"
	"sync"
	"time"
)

type EventType string

const (
	EventFlowReceived   EventType = "flow_received"
	EventDetection      EventType = "detection"
	EventIncident       EventType = "incident"
	EventMitigation     EventType = "mitigation"
	EventBaselineUpdate EventType = "baseline_update"
	EventError          EventType = "error"
)

type Event struct {
	ID        string                 `json:"id"`
	Timestamp time.Time              `json:"timestamp"`
	Type      EventType              `json:"type"`
	Source    string                 `json:"source"`
	Payload   map[string]interface{} `json:"payload,omitempty"`
}

var (
	eventMu   sync.Mutex
	eventChan chan Event
	handlers  []func(Event)
)

func init() {
	eventChan = make(chan Event, 10000)
	go eventDispatcher()
}

func eventDispatcher() {
	for ev := range eventChan {
		eventMu.Lock()
		hs := make([]func(Event), len(handlers))
		copy(hs, handlers)
		eventMu.Unlock()
		for _, h := range hs {
			go h(ev)
		}
	}
}

func RegisterHandler(h func(Event)) {
	eventMu.Lock()
	defer eventMu.Unlock()
	handlers = append(handlers, h)
}

func Emit(t EventType, source string, payload map[string]interface{}) {
	ev := Event{
		ID:        newID(),
		Timestamp: time.Now().UTC(),
		Type:      t,
		Source:    source,
		Payload:   payload,
	}
	select {
	case eventChan <- ev:
	default:
		log.Printf("telemetry: event channel full, dropping event %s", t)
	}
}

func newID() string {
	return time.Now().UTC().Format("20060102150405.000000000")
}
