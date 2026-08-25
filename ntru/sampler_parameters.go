package ntru

const referenceSmoothing = 1.32

func referenceRSquare() float64 {
	return referenceSmoothing * referenceSmoothing
}
