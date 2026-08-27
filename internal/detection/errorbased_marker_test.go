package detection

import "testing"

// A PostgreSQL parse error quotes the offending token from the payload back
// into the page. That echo is not evidence of evaluation, and treating it as
// evidence reports a vulnerability against the wrong backend (observed on
// PortSwigger's "Visible error-based SQL injection" lab, where an MSSQL
// `IN (SELECT ('r0oth3x49~1337~END'))` payload only ever produced
// `ERROR: syntax error at or near "r0oth3x49"`).
func TestHasDelimitedMarker(t *testing.T) {
	cases := []struct {
		name     string
		evidence string
		want     bool
	}{
		{"postgres token echo", `ERROR: syntax error at or near "r0oth3x49"`, false},
		{"bare marker", "r0oth3x49", false},
		{"open delimiter only", "r0oth3x49~1337", false},
		{"mssql conversion", `Conversion failed when converting the varchar value 'r0oth3x49~1337~END' to data type int.`, true},
		{"postgres cast", `invalid input syntax for type integer: "r0oth3x49~PostgreSQL 12.22~END"`, true},
		{"mysql injected", `XPATH syntax error: '~Injected~5.7.44~END'`, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := hasDelimitedMarker(tc.evidence); got != tc.want {
				t.Fatalf("hasDelimitedMarker(%q) = %v, want %v", tc.evidence, got, tc.want)
			}
		})
	}
}
