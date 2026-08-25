package credential

import "fmt"

const (
	IntGenISISKeyModelAllTernaryCarrierAligned = "all-ternary-carrier-aligned"
	IntGenISISDomainTernary                    = "ternary"
	IntGenISISDomainBoundedRange               = "bounded-range"
	IntGenISISDegreeModePaperEq3               = "paper-equation-3"

	IntGenISISLiveBound               int64 = 1
	IntGenISISPayloadLen                    = 928
	IntGenISISPRFKeyTritLen                 = 96
	IntGenISISPRFPoseidonKeyLen             = 8
	IntGenISISPRFTritsPerPoseidonLane       = 12
	IntGenISISPRFTritBase             int64 = 3
	IntGenISISPRFCarrierDigitLen            = 48
	IntGenISISPRFCarrierDigitsPerLane       = 6
	IntGenISISPRFCarrierBase          int64 = 9
)

type MessageSlot struct {
	Poly  int `json:"poly"`
	Coeff int `json:"coeff"`
}

// SemanticMessageLayout records the compiler's fixed internal coefficient
// placement for the logically contiguous message m || k: 928 payload trits
// followed by 96 PRF-key trits. Attribute and Key remain ordered by logical
// payload/key index; callers never construct this physical placement.
type SemanticMessageLayout struct {
	LayoutID             string        `json:"layout_id"`
	PrimitiveProfileID   string        `json:"primitive_profile_id"`
	RingDegree           int           `json:"ring_degree"`
	MessageRows          int           `json:"message_rows"`
	AttributeRows        int           `json:"attribute_rows"`
	KeyRows              int           `json:"key_rows"`
	Attribute            []MessageSlot `json:"attribute_slots"`
	Key                  []MessageSlot `json:"key_slots"`
	Bound                int64         `json:"bound"`
	PackedKeyLen         int           `json:"packed_key_len"`
	KeyTritsPerLane      int           `json:"key_trits_per_lane"`
	KeyTritBase          int64         `json:"key_trit_base"`
	CarrierDigitLen      int           `json:"carrier_digit_len"`
	CarrierDigitsPerLane int           `json:"carrier_digits_per_lane"`
	CarrierBase          int64         `json:"carrier_base"`
	KeyModel             string        `json:"key_model"`
	MSEDomain            string        `json:"mse_domain"`
	KeyDomain            string        `json:"key_domain"`
	DegreeMode           string        `json:"degree_mode"`
}

type SemanticMessage struct {
	M     [][]int64 `json:"M"`
	MAttr [][]int64 `json:"m"`
	K     [][]int64 `json:"k"`
}

func DefaultSemanticMessageLayout(profile IntGenISISProfile, lenKey int) (SemanticMessageLayout, error) {
	if _, ok := LookupIntGenISISProfile(profile.Name); !ok {
		return SemanticMessageLayout{}, fmt.Errorf("unsupported IntGenISIS profile %q", profile.Name)
	}
	if lenKey != IntGenISISPRFPoseidonKeyLen {
		return SemanticMessageLayout{}, fmt.Errorf("IntGenISIS ternary key layout requires Poseidon lenkey=%d, got %d", IntGenISISPRFPoseidonKeyLen, lenKey)
	}
	if profile.N != IntGenISISPayloadLen+IntGenISISPRFKeyTritLen || profile.EllM != 1 {
		return SemanticMessageLayout{}, fmt.Errorf("IntGenISIS all-ternary semantic layout requires one degree-%d message polynomial", IntGenISISPayloadLen+IntGenISISPRFKeyTritLen)
	}
	if IntGenISISPRFKeyTritLen != IntGenISISPRFPoseidonKeyLen*IntGenISISPRFTritsPerPoseidonLane {
		return SemanticMessageLayout{}, fmt.Errorf("invalid IntGenISIS ternary PRF key geometry")
	}
	if IntGenISISPRFKeyTritLen != 2*IntGenISISPRFCarrierDigitLen ||
		IntGenISISPRFCarrierDigitLen != IntGenISISPRFPoseidonKeyLen*IntGenISISPRFCarrierDigitsPerLane {
		return SemanticMessageLayout{}, fmt.Errorf("invalid IntGenISIS ternary PRF key/carrier geometry")
	}

	attribute, key := semanticMessageSlots()
	layout := SemanticMessageLayout{
		LayoutID:             IntGenISISLayoutID,
		PrimitiveProfileID:   profile.Name,
		RingDegree:           profile.N,
		MessageRows:          profile.EllM,
		AttributeRows:        profile.EllM,
		KeyRows:              profile.EllM,
		Attribute:            attribute,
		Key:                  key,
		Bound:                IntGenISISLiveBound,
		PackedKeyLen:         IntGenISISPRFPoseidonKeyLen,
		KeyTritsPerLane:      IntGenISISPRFTritsPerPoseidonLane,
		KeyTritBase:          IntGenISISPRFTritBase,
		CarrierDigitLen:      IntGenISISPRFCarrierDigitLen,
		CarrierDigitsPerLane: IntGenISISPRFCarrierDigitsPerLane,
		CarrierBase:          IntGenISISPRFCarrierBase,
		KeyModel:             IntGenISISKeyModelAllTernaryCarrierAligned,
		MSEDomain:            IntGenISISDomainTernary,
		KeyDomain:            IntGenISISDomainTernary,
		DegreeMode:           IntGenISISDegreeModePaperEq3,
	}
	if err := layout.validate(); err != nil {
		return SemanticMessageLayout{}, err
	}
	return layout, nil
}

// EncodeSemanticMessage embeds a logically ordered payload and PRF key. The
// caller never supplies physical message coordinates: payload[i] is placed at
// layout.Attribute[i], and key[i] at layout.Key[i].
func EncodeSemanticMessage(layout SemanticMessageLayout, payload []int64, key []int64) (SemanticMessage, error) {
	if err := layout.validate(); err != nil {
		return SemanticMessage{}, err
	}
	if payload == nil {
		payload = make([]int64, len(layout.Attribute))
	}
	if len(payload) != len(layout.Attribute) {
		return SemanticMessage{}, fmt.Errorf("payload length=%d want %d", len(payload), len(layout.Attribute))
	}
	if len(key) != len(layout.Key) {
		return SemanticMessage{}, fmt.Errorf("PRF key trit length=%d want %d", len(key), len(layout.Key))
	}

	mAttr := zeroRows(layout.AttributeRows, layout.RingDegree)
	for i, slot := range layout.Attribute {
		if !isTernaryInt64(payload[i]) {
			return SemanticMessage{}, fmt.Errorf("payload[%d]=%d outside ternary domain {-1,0,1}", i, payload[i])
		}
		mAttr[slot.Poly][slot.Coeff] = payload[i]
	}
	kRows := zeroRows(layout.KeyRows, layout.RingDegree)
	for i, slot := range layout.Key {
		if !isTernaryInt64(key[i]) {
			return SemanticMessage{}, fmt.Errorf("PRF key trit[%d]=%d outside ternary domain {-1,0,1}", i, key[i])
		}
		kRows[slot.Poly][slot.Coeff] = key[i]
	}
	M := zeroRows(layout.MessageRows, layout.RingDegree)
	for r := range M {
		for c := range M[r] {
			M[r][c] = mAttr[r][c] + kRows[r][c]
		}
	}
	msg := SemanticMessage{M: M, MAttr: mAttr, K: kRows}
	if err := ValidateSemanticMessage(layout, msg); err != nil {
		return SemanticMessage{}, err
	}
	return msg, nil
}

func decodeSemanticMessage(layout SemanticMessageLayout, M [][]int64) (SemanticMessage, error) {
	if err := layout.validate(); err != nil {
		return SemanticMessage{}, err
	}
	if err := validateRows("M", M, layout.MessageRows, layout.RingDegree); err != nil {
		return SemanticMessage{}, err
	}
	mAttr := zeroRows(layout.AttributeRows, layout.RingDegree)
	for _, slot := range layout.Attribute {
		mAttr[slot.Poly][slot.Coeff] = M[slot.Poly][slot.Coeff]
	}
	kRows := zeroRows(layout.KeyRows, layout.RingDegree)
	for _, slot := range layout.Key {
		kRows[slot.Poly][slot.Coeff] = M[slot.Poly][slot.Coeff]
	}
	msg := SemanticMessage{M: cloneInt64Rows(M), MAttr: mAttr, K: kRows}
	if err := ValidateSemanticMessage(layout, msg); err != nil {
		return SemanticMessage{}, err
	}
	return msg, nil
}

func ValidateSemanticMessage(layout SemanticMessageLayout, msg SemanticMessage) error {
	if err := layout.validate(); err != nil {
		return err
	}
	if err := validateRows("M", msg.M, layout.MessageRows, layout.RingDegree); err != nil {
		return err
	}
	if err := validateRows("m", msg.MAttr, layout.AttributeRows, layout.RingDegree); err != nil {
		return err
	}
	if err := validateRows("k", msg.K, layout.KeyRows, layout.RingDegree); err != nil {
		return err
	}
	attrAllowed := slotSet(layout.Attribute)
	keyAllowed := slotSet(layout.Key)
	for r := 0; r < layout.MessageRows; r++ {
		for c := 0; c < layout.RingDegree; c++ {
			id := slotKey(r, c)
			if !isTernaryInt64(msg.M[r][c]) {
				return fmt.Errorf("message M[%d][%d]=%d outside ternary domain {-1,0,1}", r, c, msg.M[r][c])
			}
			if attrAllowed[id] {
				if !isTernaryInt64(msg.MAttr[r][c]) {
					return fmt.Errorf("m[%d][%d]=%d outside ternary domain {-1,0,1}", r, c, msg.MAttr[r][c])
				}
			} else if msg.MAttr[r][c] != 0 {
				return fmt.Errorf("m has nonzero value outside payload at poly=%d coeff=%d", r, c)
			}
			if keyAllowed[id] {
				if !isTernaryInt64(msg.K[r][c]) {
					return fmt.Errorf("k[%d][%d]=%d outside ternary domain {-1,0,1}", r, c, msg.K[r][c])
				}
			} else if msg.K[r][c] != 0 {
				return fmt.Errorf("k has nonzero value outside PRF key at poly=%d coeff=%d", r, c)
			}
			if msg.M[r][c] != msg.MAttr[r][c]+msg.K[r][c] {
				return fmt.Errorf("message decomposition M=m+k mismatch at poly=%d coeff=%d", r, c)
			}
		}
	}
	return nil
}

func PRFKeyFromSemanticMessage(layout SemanticMessageLayout, M [][]int64) ([]int64, error) {
	trits, err := prfKeyTritsFromSemanticMessage(layout, M)
	if err != nil {
		return nil, err
	}
	return packPRFKeyTrits(trits)
}

func prfKeyTritsFromSemanticMessage(layout SemanticMessageLayout, M [][]int64) ([]int64, error) {
	msg, err := decodeSemanticMessage(layout, M)
	if err != nil {
		return nil, err
	}
	out := make([]int64, len(layout.Key))
	for i, slot := range layout.Key {
		out[i] = msg.K[slot.Poly][slot.Coeff]
	}
	return out, nil
}

func packPRFKeyTrits(trits []int64) ([]int64, error) {
	if len(trits) != IntGenISISPRFKeyTritLen {
		return nil, fmt.Errorf("PRF key trit length=%d want %d", len(trits), IntGenISISPRFKeyTritLen)
	}
	maxPacked := int64(1)
	for i := 0; i < IntGenISISPRFCarrierDigitsPerLane; i++ {
		maxPacked *= IntGenISISPRFCarrierBase
	}
	maxPacked--
	if maxPacked >= int64(IntGenISISSharedModulusQ) {
		return nil, fmt.Errorf("packed PRF key max=%d must be below q=%d", maxPacked, IntGenISISSharedModulusQ)
	}
	out := make([]int64, IntGenISISPRFPoseidonKeyLen)
	for lane := 0; lane < IntGenISISPRFPoseidonKeyLen; lane++ {
		pow := int64(1)
		for digit := 0; digit < IntGenISISPRFCarrierDigitsPerLane; digit++ {
			pair := lane*IntGenISISPRFCarrierDigitsPerLane + digit
			low, high := trits[2*pair], trits[2*pair+1]
			if !isTernaryInt64(low) || !isTernaryInt64(high) {
				return nil, fmt.Errorf("PRF key trit pair %d=(%d,%d) is not ternary", pair, low, high)
			}
			carrierDigit := (low + 1) + IntGenISISPRFTritBase*(high+1)
			out[lane] += carrierDigit * pow
			pow *= IntGenISISPRFCarrierBase
		}
	}
	return out, nil
}

func ZeroSemanticAttributes(layout SemanticMessageLayout) []int64 {
	return make([]int64, len(layout.Attribute))
}

func (l SemanticMessageLayout) validate() error {
	if l.LayoutID != IntGenISISLayoutID || l.PrimitiveProfileID == "" {
		return fmt.Errorf("semantic message layout identity mismatch")
	}
	profile, ok := LookupIntGenISISProfile(l.PrimitiveProfileID)
	if !ok {
		return fmt.Errorf("unsupported IntGenISIS primitive profile %q", l.PrimitiveProfileID)
	}
	if l.RingDegree != profile.N || l.MessageRows != profile.EllM || l.RingDegree != 1024 || l.MessageRows != 1 {
		return fmt.Errorf("semantic layout dimensions do not match the all-ternary primitive profile")
	}
	if l.MSEDomain != IntGenISISDomainTernary || l.KeyDomain != IntGenISISDomainTernary {
		return fmt.Errorf("semantic layout requires ternary MSE and key domains, got mse=%q key=%q", l.MSEDomain, l.KeyDomain)
	}
	if l.DegreeMode != IntGenISISDegreeModePaperEq3 {
		return fmt.Errorf("unsupported semantic degree mode %q", l.DegreeMode)
	}
	if l.AttributeRows != l.MessageRows || l.KeyRows != l.MessageRows || l.Bound != IntGenISISLiveBound {
		return fmt.Errorf("invalid all-ternary semantic message dimensions or bound")
	}
	if l.PackedKeyLen != IntGenISISPRFPoseidonKeyLen ||
		l.KeyTritsPerLane != IntGenISISPRFTritsPerPoseidonLane || l.KeyTritBase != IntGenISISPRFTritBase ||
		l.CarrierDigitLen != IntGenISISPRFCarrierDigitLen || l.CarrierDigitsPerLane != IntGenISISPRFCarrierDigitsPerLane || l.CarrierBase != IntGenISISPRFCarrierBase ||
		l.KeyModel != IntGenISISKeyModelAllTernaryCarrierAligned {
		return fmt.Errorf("unsupported all-ternary PRF key model")
	}
	if len(l.Attribute) != IntGenISISPayloadLen || len(l.Key) != IntGenISISPRFKeyTritLen {
		return fmt.Errorf("semantic slots payload/key=%d/%d want %d/%d", len(l.Attribute), len(l.Key), IntGenISISPayloadLen, IntGenISISPRFKeyTritLen)
	}

	wantAttribute, wantKey := semanticMessageSlots()
	for i, slot := range l.Attribute {
		if slot != wantAttribute[i] {
			return fmt.Errorf("payload slot %d=%+v want %+v", i, slot, wantAttribute[i])
		}
	}
	for i, slot := range l.Key {
		if slot != wantKey[i] {
			return fmt.Errorf("PRF key trit slot %d=%+v want %+v", i, slot, wantKey[i])
		}
	}
	covered := make(map[[2]int]string, l.RingDegree*l.MessageRows)
	for label, slots := range map[string][]MessageSlot{"payload": l.Attribute, "key": l.Key} {
		for _, slot := range slots {
			if slot.Poly < 0 || slot.Poly >= l.MessageRows || slot.Coeff < 0 || slot.Coeff >= l.RingDegree {
				return fmt.Errorf("semantic %s slot out of range poly=%d coeff=%d", label, slot.Poly, slot.Coeff)
			}
			id := slotKey(slot.Poly, slot.Coeff)
			if prior, duplicate := covered[id]; duplicate {
				return fmt.Errorf("semantic slot poly=%d coeff=%d occurs in both %s and %s", slot.Poly, slot.Coeff, prior, label)
			}
			covered[id] = label
		}
	}
	if len(covered) != l.RingDegree*l.MessageRows {
		return fmt.Errorf("semantic payload/key slots cover %d coordinates want %d", len(covered), l.RingDegree*l.MessageRows)
	}
	return nil
}

func semanticMessageSlots() ([]MessageSlot, []MessageSlot) {
	attribute := make([]MessageSlot, 0, IntGenISISPayloadLen)
	for coeff := 0; coeff < 896; coeff++ {
		attribute = append(attribute, MessageSlot{Poly: 0, Coeff: coeff})
	}
	for coeff := 976; coeff < 992; coeff++ {
		attribute = append(attribute, MessageSlot{Poly: 0, Coeff: coeff})
	}
	for coeff := 1008; coeff < 1024; coeff++ {
		attribute = append(attribute, MessageSlot{Poly: 0, Coeff: coeff})
	}
	key := make([]MessageSlot, IntGenISISPRFKeyTritLen)
	for pair := 0; pair < IntGenISISPRFCarrierDigitLen; pair++ {
		if pair < 32 {
			key[2*pair] = MessageSlot{Poly: 0, Coeff: 896 + pair}
			key[2*pair+1] = MessageSlot{Poly: 0, Coeff: 928 + pair}
		} else {
			lane := pair - 32
			key[2*pair] = MessageSlot{Poly: 0, Coeff: 960 + lane}
			key[2*pair+1] = MessageSlot{Poly: 0, Coeff: 992 + lane}
		}
	}
	return attribute, key
}

func validateRows(name string, rows [][]int64, wantRows, wantDegree int) error {
	if len(rows) != wantRows {
		return fmt.Errorf("%s rows=%d want %d", name, len(rows), wantRows)
	}
	for i := range rows {
		if len(rows[i]) != wantDegree {
			return fmt.Errorf("%s[%d] length=%d want %d", name, i, len(rows[i]), wantDegree)
		}
	}
	return nil
}

func zeroRows(rows, degree int) [][]int64 {
	out := make([][]int64, rows)
	for i := range out {
		out[i] = make([]int64, degree)
	}
	return out
}

func cloneInt64Rows(in [][]int64) [][]int64 {
	out := make([][]int64, len(in))
	for i := range in {
		out[i] = append([]int64(nil), in[i]...)
	}
	return out
}

func slotSet(slots []MessageSlot) map[[2]int]bool {
	out := make(map[[2]int]bool, len(slots))
	for _, slot := range slots {
		out[slotKey(slot.Poly, slot.Coeff)] = true
	}
	return out
}

func slotKey(poly, coeff int) [2]int {
	return [2]int{poly, coeff}
}

func isTernaryInt64(v int64) bool {
	return v >= -1 && v <= 1
}
