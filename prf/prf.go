package prf

import "fmt"

// FixedZeroLaneCount is the number of canonical zero lanes between the eight
// packed key lanes and the single hidden nonce lane.
const FixedZeroLaneCount = 11

// NonceSpaceSize is the closed semantic nonce space proved by the showing
// relation. LenNonce remains the complete trailing-state width in Params.
const NonceSpaceSize = 16

func tag(key, nonce []Elem, params *Params) ([]Elem, error) {
	if err := params.Validate(); err != nil {
		return nil, err
	}
	state, err := concatKeyNonce(key, nonce, params)
	if err != nil {
		return nil, err
	}
	t := len(state)
	orig := make([]Elem, t)
	copy(orig, state)
	permuteInPlace(state, params)
	f := newField(params.Q)
	for i := 0; i < t; i++ {
		state[i] = f.add(state[i], orig[i])
	}
	return state[:params.LenTag], nil
}

// TagNonce computes the presentation tag from the packed key, eleven fixed
// zero lanes, and one hidden nonce in [0,16).
func TagNonce(key []Elem, nonce Elem, params *Params) ([]Elem, error) {
	if params == nil || params.LenNonce != FixedZeroLaneCount+1 {
		return nil, fmt.Errorf("presentation PRF requires %d trailing-state lanes", FixedZeroLaneCount+1)
	}
	if uint64(nonce) >= NonceSpaceSize {
		return nil, fmt.Errorf("nonce %d is outside [0,%d)", nonce, NonceSpaceSize)
	}
	input := make([]Elem, FixedZeroLaneCount+1)
	input[FixedZeroLaneCount] = nonce
	return tag(key, input, params)
}
