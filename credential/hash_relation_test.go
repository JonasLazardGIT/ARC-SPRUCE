package credential

import "testing"

func TestValidateHashRelationAcceptsOnlyRetainedRelation(t *testing.T) {
	if err := ValidateHashRelation(HashRelationBBTran); err != nil {
		t.Fatalf("retained relation rejected: %v", err)
	}
	for _, relation := range []string{"", "bbs", "BB_TRAN", "bb-tran"} {
		if err := ValidateHashRelation(relation); err == nil {
			t.Fatalf("unsupported relation %q accepted", relation)
		}
	}
}
