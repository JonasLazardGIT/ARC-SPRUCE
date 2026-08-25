package credential

import "fmt"

const HashRelationBBTran = "bb_tran"

func ValidateHashRelation(relation string) error {
	if relation != HashRelationBBTran {
		return fmt.Errorf("invalid hash_relation %q: only %q is allowed", relation, HashRelationBBTran)
	}
	return nil
}
