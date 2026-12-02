package detection

// EWMA - Exponentially Weighted Moving Average
type EWMA struct {
	alpha float64
	value float64
	init  bool
}

func NewEWMA(alpha float64) *EWMA {
	return &EWMA{alpha: alpha}
}

func (e *EWMA) Update(value float64) float64 {
	if !e.init {
		e.value = value
		e.init = true
		return value
	}
	e.value = e.alpha*value + (1-e.alpha)*e.value
	return e.value
}

func (e *EWMA) Value() float64 {
	return e.value
}
