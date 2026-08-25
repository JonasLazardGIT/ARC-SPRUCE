// Package paperinfo provides the anonymous paper identity and the exact
// implementation scope reported by the research artifact.
package paperinfo

// These constants are the single anonymous paper and artifact descriptor used
// by text and JSON output.
const (
	ArtifactName = "SPRUCE"
	PaperTitle   = "ARC-SPRUCE: Post-Quantum Blind Signatures and Anonymous Rate-Limiting Credentials"

	Section3 = "Section 3: Blind Signatures"
	Section4 = "Section 4: From Blind Signatures to ARCs"
	Section5 = "Section 5: Encoding Relations for SmallWood"
	Section6 = "Section 6: Concrete Parameters and Implementation"

	ImplementationScope  = "Section 5 compiled hidden-nonce statement"
	AcceptedResultsScope = "Section 6 accepted measurements"
	LiveMeasurementScope = "live measurement; not accepted Section 6 evidence"
)

// Reference makes a JSON result self-describing without embedding author,
// repository-owner, DOI, or submission-link metadata during anonymous review.
type Reference struct {
	Title               string   `json:"title"`
	Sections            []string `json:"sections"`
	ImplementationScope string   `json:"implementation_scope,omitempty"`
	MeasurementScope    string   `json:"measurement_scope,omitempty"`
}

// NewReference returns an independent paper reference for a command or report.
func NewReference(sections []string, measurementScope string) Reference {
	return Reference{
		Title:               PaperTitle,
		Sections:            append([]string(nil), sections...),
		ImplementationScope: ImplementationScope,
		MeasurementScope:    measurementScope,
	}
}
