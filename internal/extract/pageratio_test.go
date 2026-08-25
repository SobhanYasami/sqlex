package extract

import "testing"

// The nearest-reference decision only takes over when page similarity is the
// sole discriminator; a content-length or status-code split is sharper and is
// left to the detection comparison.
func TestUsesPageRatio(t *testing.T) {
	for _, tc := range []struct {
		name  string
		cases []string
		want  bool
	}{
		{"ratio alone", []string{"Page Ratio"}, true},
		{"ratio with a content-length split", []string{"Content Length", "Page Ratio"}, false},
		{"content length alone", []string{"Content Length"}, false},
		{"nothing recorded", nil, false},
	} {
		if got := usesPageRatio(tc.cases); got != tc.want {
			t.Fatalf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}
