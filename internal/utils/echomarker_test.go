package utils

import "strings"

import "testing"

// Body and payload captured from PortSwigger's "Visible error-based SQL
// injection" lab: the application prints its failing statement, truncated a
// couple of characters short of the payload, so the marker survives
// StripPayloadEcho even though nothing was ever evaluated.
const labEcho = `<h4>Unterminated string literal started at position 95 in SQL SELECT * FROM tracking ` +
	`WHERE id = 'XlA8TvgX2RNUXpGP' AND 3082 IN (SELECT ('r0oth3x49~1337~END')'. Expected  char</h4>`

const labPayload = `' AND 3082 IN (SELECT ('r0oth3x49~1337~END'))-- `

func TestStripEchoedMarkersDropsTruncatedEcho(t *testing.T) {
	got := StripEchoedMarkers(StripPayloadEcho(labEcho, labPayload), labPayload)
	if strings.Contains(got, "r0oth3x49~1337~END") {
		t.Fatalf("truncated request echo survived as evidence: %q", got)
	}
}

func TestStripEchoedMarkersKeepsDBMSOutput(t *testing.T) {
	cases := map[string]string{
		"mssql conversion": `Conversion failed when converting the varchar value 'r0oth3x49~1337~END' to data type int.`,
		"postgres cast":    `ERROR: invalid input syntax for type numeric: "r0oth3x49~PostgreSQL 12.22~END"`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			if got := StripEchoedMarkers(body, labPayload); !strings.Contains(got, "r0oth3x49~") {
				t.Fatalf("real DBMS output was stripped: %q", got)
			}
		})
	}
}

// A payload that never carries the literal marker -- PostgreSQL's CHR() chain --
// cannot be echoed into a false positive, so nothing is stripped.
func TestStripEchoedMarkersIgnoresMarkerlessPayload(t *testing.T) {
	chr := `AND 9141=CAST(((CHR(114)||CHR(48)||CHR(111)))||1337::text AS NUMERIC)`
	body := `ERROR: invalid input syntax for type numeric: "r0oth3x49~1337~END"`
	if got := StripEchoedMarkers(body, chr); got != body {
		t.Fatalf("body changed for a payload with no marker literal: %q", got)
	}
}
