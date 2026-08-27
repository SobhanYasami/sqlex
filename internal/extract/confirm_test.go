package extract

import "testing"

// The equality probe costs one extra request per character, so it has to be
// spent only where a wrong answer is possible: the time channel. A boolean or
// error channel is deterministic and must not pay for it.
func TestNeedsCharConfirmationOnlyOnTimeVector(t *testing.T) {
	cases := []struct {
		vectorType string
		want       bool
	}{
		{"time_vector", true},
		{"boolean_vector", false},
		{"error_vector", false},
		{"", false},
	}
	for _, c := range cases {
		if got := needsCharConfirmation(ExtractionCtx{VectorType: c.vectorType}); got != c.want {
			t.Errorf("needsCharConfirmation(%q) = %v, want %v", c.vectorType, got, c.want)
		}
	}
}
