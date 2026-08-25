package prf

import "fmt"

func isFullRound(params *Params, globalRound int) bool {
	if params == nil {
		return false
	}
	if globalRound < 0 {
		return false
	}
	if globalRound < params.RF/2 {
		return true
	}
	if globalRound < params.RF/2+params.RP {
		return false
	}
	return true
}

// fullRoundIndex maps a full-round position in the global schedule to CExt.
// Callers first classify the position with isFullRound.
func fullRoundIndex(params *Params, globalRound int) int {
	if globalRound < params.RF/2 {
		return globalRound
	}
	return globalRound - params.RP
}

func concatKeyNonce(key, nonce []Elem, params *Params) ([]Elem, error) {
	if params == nil {
		return nil, fmt.Errorf("nil params")
	}
	if len(key) != params.LenKey {
		return nil, fmt.Errorf("len(key)=%d want %d", len(key), params.LenKey)
	}
	if len(nonce) != params.LenNonce {
		return nil, fmt.Errorf("len(nonce)=%d want %d", len(nonce), params.LenNonce)
	}
	t := params.T()
	state := make([]Elem, t)
	copy(state, key)
	copy(state[params.LenKey:], nonce)
	return state, nil
}
