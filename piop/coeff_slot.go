package piop

// coeffSlot identifies one coefficient in a committed row. It is used by the
// retained PRF input-trace relation to bind packed trace values to source rows.
type coeffSlot struct {
	Row   int
	Coeff int
}

func cloneCoeffSlots(src []coeffSlot) []coeffSlot {
	if len(src) == 0 {
		return nil
	}
	out := make([]coeffSlot, len(src))
	copy(out, src)
	return out
}
