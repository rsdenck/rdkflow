package baseline

import (
	"sync"
)

func (m *Manager) GetEWMAAndStdDev(dim, field, value string) (float64, float64, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	key := dim + ":" + field + ":" + value
	b, ok := m.baselines[key]
	if !ok {
		return 0, 0, false
	}
	return b.EWMA, b.StdDev, true
}

var _ = sync.Mutex{}
