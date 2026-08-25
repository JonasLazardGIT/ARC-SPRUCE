package paperinfo

import "testing"

func TestAnonymousPaperIdentityIsComplete(t *testing.T) {
	reference := NewReference([]string{Section5, Section6}, LiveMeasurementScope)
	if reference.Title != PaperTitle || len(reference.Sections) != 2 ||
		reference.ImplementationScope != ImplementationScope || reference.MeasurementScope != LiveMeasurementScope {
		t.Fatalf("incomplete paper reference: %+v", reference)
	}
	reference.Sections[0] = "changed"
	second := NewReference([]string{Section5, Section6}, LiveMeasurementScope)
	if second.Sections[0] != Section5 {
		t.Fatal("paper reference shares mutable section storage")
	}
}
