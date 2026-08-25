package piop

func signatureShortnessMaxDegree(spec linfSpec) int {
	maxDeg := 1
	for i := 0; i < spec.L; i++ {
		if deg := maxDegreeFromCoeffs(spec.PDi[i]); deg > maxDeg {
			maxDeg = deg
		}
	}
	if spec.Guard == nil {
		return maxDeg
	}
	if spec.Guard.Degree > maxDeg {
		maxDeg = spec.Guard.Degree
	}
	return maxDeg
}
