package piop

func proofUsesPaperQPayloadOnly(proof *Proof) bool {
	return proof != nil
}

func proofQRowsExpected(proof *Proof) int {
	if proof == nil {
		return 0
	}
	if len(proof.GammaPrimeK) > 0 {
		return len(proof.GammaPrimeK) * proof.Theta
	}
	if rows := proof.QPayloadMatrix(); len(rows) > 0 {
		return len(rows)
	}
	return 0
}
