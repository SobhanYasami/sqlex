package extract

import (
	"testing"

	"github.com/SobhanYasami/sqlex/internal/config"
)

// A time-based run narrates itself whatever the verbosity, because its silence
// is measured in tens of minutes. The fast channels stay quiet unless asked.
func TestShowsProgress(t *testing.T) {
	cases := []struct {
		name       string
		verbose    int
		vectorType string
		want       bool
	}{
		{"time vector at default verbosity", 1, "time_vector", true},
		{"boolean vector at default verbosity", 1, "boolean_vector", false},
		{"error vector at default verbosity", 1, "error_vector", false},
		{"boolean vector when asked", 2, "boolean_vector", true},
	}
	for _, c := range cases {
		got := showsProgress(&config.Config{Verbose: c.verbose}, ExtractionCtx{VectorType: c.vectorType})
		if got != c.want {
			t.Errorf("%s: showsProgress = %v, want %v", c.name, got, c.want)
		}
	}
}
