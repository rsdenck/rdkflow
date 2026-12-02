package incidents

import (
	"time"

	"rdkflow/internal/model"
)

type Timeline struct {
	entries []model.IncidentTimelineEntry
}

func NewTimeline() *Timeline {
	return &Timeline{}
}

func (t *Timeline) Add(event, detail string) {
	t.entries = append(t.entries, model.IncidentTimelineEntry{
		Timestamp: timeNow(),
		Event:     event,
		Detail:    detail,
	})
}

func (t *Timeline) Entries() []model.IncidentTimelineEntry {
	out := make([]model.IncidentTimelineEntry, len(t.entries))
	copy(out, t.entries)
	return out
}

func timeNow() time.Time {
	return time.Now().UTC()
}
