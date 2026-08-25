package utils

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/SobhanYasami/sqlex/internal/request"
)

func TestPrepareAttackRequestGET(t *testing.T) {
	p := request.Parameter{Key: "id", Value: "1"}
	got := PrepareAttackRequest("http://t/vuln?id=1", " AND 3078=3078", p, "GET", false, false, false, true, "MySQL")
	want := "http://t/vuln?id=1 AND 3078=3078"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestPrepareAttackRequestGETEncoded(t *testing.T) {
	p := request.Parameter{Key: "id", Value: "1"}
	got := PrepareAttackRequest("http://t/vuln?id=1", " AND 3078=3078", p, "GET", false, false, false, false, "MySQL")
	if strings.Count(got, "id=") != 1 {
		t.Fatalf("parameter duplicated: %q", got)
	}
	if !strings.Contains(got, "id=1%20AND%203078%3D3078") {
		t.Fatalf("payload not appended to value: %q", got)
	}
}

// A parameter name must not match inside a longer name.
func TestPrepareAttackRequestSubstringKey(t *testing.T) {
	p := request.Parameter{Key: "id", Value: "7"}
	got := PrepareAttackRequest("http://t/x?userid=5&id=7", " AND 1=1", p, "GET", false, false, false, true, "MySQL")
	want := "http://t/x?userid=5&id=7 AND 1=1"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestPrepareAttackRequestPOST(t *testing.T) {
	p := request.Parameter{Key: "user", Value: "admin"}
	got := PrepareAttackRequest("user=admin&pass=x", "' OR 1=1-- -", p, "POST", false, false, false, true, "MySQL")
	want := "user=admin' OR 1=1-- -&pass=x"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestPrepareAttackRequestCookie(t *testing.T) {
	p := request.Parameter{Key: "sess", Value: "abc"}
	got := PrepareAttackRequest("Cookie: sess=abc; lang=en", " AND 1=1", p, "COOKIE", false, false, false, true, "MySQL")
	want := "Cookie: sess=abc AND 1=1; lang=en"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestPrepareAttackRequestHeader(t *testing.T) {
	p := request.Parameter{Key: "User-Agent", Value: "curl/8"}
	got := PrepareAttackRequest("User-Agent: curl/8", " AND 1=1", p, "HEADER", false, false, false, true, "MySQL")
	want := "User-Agent: curl/8 AND 1=1"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestPrepareAttackRequestJSON(t *testing.T) {
	p := request.Parameter{Key: "query", Value: "test", Type: "JSON "}
	got := PrepareAttackRequest(`{"query":"test","page":1}`, "' AND 1=1-- -", p, "POST", true, false, false, true, "MySQL")
	want := `{"query":"test' AND 1=1-- -","page":1}`
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

// A "*" marker in the value means the payload replaces the marker in place.
func TestPrepareAttackRequestCustomMarker(t *testing.T) {
	p := request.Parameter{Key: "id", Value: "1*"}
	got := PrepareAttackRequest("http://t/x?id=1*", " AND 1=1", p, "GET", false, false, false, true, "MySQL")
	want := "http://t/x?id=1 AND 1=1"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

// The cases above pass skipURLEnc=true, which skips the encoding path entirely.
// With encoding on -- the default -- the header block must not be percent
// encoded: "Cookie: pid=1" would become "Cookie:%20pid=1", the parameter regex
// anchored on ": " would stop matching, and the payload would be dropped
// without any error.
func TestPrepareAttackRequestCookieEncodingOn(t *testing.T) {
	p := request.Parameter{Key: "pid", Value: "1"}
	got := PrepareAttackRequest("Cookie: pid=1", " AND ORD(MID(DATABASE(),1,1))>79",
		p, "COOKIE", false, false, false, false, "MySQL")
	want := "Cookie: pid=1 AND ORD(MID(DATABASE(),1,1))>79"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestPrepareAttackRequestHeaderEncodingOn(t *testing.T) {
	p := request.Parameter{Key: "X-Client-Id", Value: "1"}
	got := PrepareAttackRequest("X-Client-Id: 1", " AND 1=1",
		p, "HEADER", false, false, false, false, "MySQL")
	want := "X-Client-Id: 1 AND 1=1"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

// A raw newline in a header value is request splitting, and Go's client rejects
// the request outright, so it has to be escaped even though the rest is verbatim.
func TestPrepareAttackRequestHeaderEscapesNewlines(t *testing.T) {
	p := request.Parameter{Key: "X-Client-Id", Value: "1"}
	got := PrepareAttackRequest("X-Client-Id: 1", " AND 1=1\r\nX-Evil: 1",
		p, "HEADER", false, false, false, false, "MySQL")
	if strings.ContainsAny(got, "\r\n") {
		t.Fatalf("newline survived into the header: %q", got)
	}
}

// An unquoted JSON scalar cannot hold a payload and stay parseable. If the body
// stops being valid JSON the application never runs the query, so the injection
// is invisible rather than merely unexploited.
func TestPrepareAttackRequestJSONUnquotedScalarStaysValid(t *testing.T) {
	p := request.Parameter{Key: "id", Value: "1", Type: "JSON "}
	got := PrepareAttackRequest(`{"id": 1}`, " AND 09566=9566",
		p, "POST", true, false, false, false, "MySQL")
	want := `{"id": "1 AND 09566=9566"}`
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	var v map[string]any
	if err := json.Unmarshal([]byte(got), &v); err != nil {
		t.Fatalf("injected body is not valid JSON: %v (%s)", err, got)
	}
}

// Error-based evidence must come from a value the DBMS computed. PostgreSQL and
// MSSQL quote the failing statement back, so the payload's own marker appears in
// the response even when nothing was evaluated -- which reports a plain syntax
// error as a confirmed injection, under whichever DBMS the payload came from.
func TestStripPayloadEchoRemovesRequestEcho(t *testing.T) {
	payload := " AND UPDATEXML(0,CONCAT_WS('(', '~','r0oth3x49','~'),0)#"
	body := "Database error: syntax error at end of input\nLINE 1: SELECT * FROM p WHERE id = 1" + payload
	if out := StripPayloadEcho(body, payload); strings.Contains(out, "r0oth3x49") {
		t.Fatalf("payload echo survived: %q", out)
	}
	computed := `invalid input syntax for type numeric: "r0oth3x49~PostgreSQL 16.14~END"`
	if out := StripPayloadEcho(computed+body, payload); !strings.Contains(out, "PostgreSQL 16.14") {
		t.Fatalf("computed evidence was stripped: %q", out)
	}
}

// The boolean discriminators are round-tripped through a string, and the names
// contain spaces. A split that drops them ("ContentLength") never compares equal
// to the names the check produces, and every inference probe reads false.
func TestSplitCaseListPreservesInnerSpaces(t *testing.T) {
	got := SplitCaseList("Content Length, Page Ratio")
	want := []string{"Content Length", "Page Ratio"}
	if len(got) != len(want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
}

// The lab that surfaced this echoed the payload back with `'` written as
// &apos;. html.EscapeString writes &#39;, so no variant matched, the echo
// survived into the comparison, and a 660-character page carrying a 40-char
// probe scored 0.972 against the same page carrying a 23-char one -- under
// SameResponse's 0.98 floor. Every DBMS probe was rejected and a confirmed
// boolean finding was discarded as a false positive.
func TestStripPayloadEchoHandlesNamedEntities(t *testing.T) {
	payload := "' AND 09143=9143-- wXyW"
	body := "<p>Gifts&apos; AND 09143=9143-- wXyW</p><p>4 results</p>"
	got := StripPayloadEcho(body, payload)
	if strings.Contains(got, "09143") {
		t.Fatalf("named-entity echo survived: %q", got)
	}
	if !strings.Contains(got, "4 results") {
		t.Fatalf("stripping ate the page: %q", got)
	}
}

func TestStripPayloadEchoStillHandlesNumericEntities(t *testing.T) {
	payload := `" AND 1=1-- x`
	body := `<p>Gifts&#34; AND 1=1-- x</p>`
	if got := StripPayloadEcho(body, payload); strings.Contains(got, "AND 1=1") {
		t.Fatalf("numeric-entity echo survived: %q", got)
	}
}

// The two pages differ only by their echoed payloads; once each page's own
// echo is removed they are the same page.
func TestSameResponseEchoIgnoresReflectedPayload(t *testing.T) {
	page := func(echo string) *request.HTTPResponse {
		return &request.HTTPResponse{
			StatusCode: 200,
			Text: "<h1>Gifts</h1><p>" + echo + "</p>" +
				"<div>High-End Gift Wrapping $41.51</div><div>Snow Delivered $27.04</div>",
		}
	}
	truePL := "' AND 09143=9143-- wXyW"
	probePL := "' AND QUOTE_IDENT(NULL) IS NULL-- wXyW"
	falsePL := "' AND 09143=9099-- wXyW"

	candidate := page("Gifts&apos; AND QUOTE_IDENT(NULL) IS NULL-- wXyW")
	reference := page("Gifts&apos; AND 09143=9143-- wXyW")
	other := &request.HTTPResponse{StatusCode: 200,
		Text: "<h1>Gifts</h1><p>Gifts&apos; AND 09143=9099-- wXyW</p><div>No results</div>"}

	if SameResponse(candidate, reference, other, false) {
		t.Error("unstripped comparison unexpectedly matched; test no longer pins the bug")
	}
	if !SameResponseEcho(candidate, reference, other, false, probePL, truePL, falsePL) {
		t.Error("stripped comparison failed to recognise the reference page")
	}
}

// Stripping must not turn the false page into the true page.
func TestSameResponseEchoStillSeparatesDifferentPages(t *testing.T) {
	trueResp := &request.HTTPResponse{StatusCode: 200,
		Text: "<h1>Gifts</h1><p>x&apos; AND 1=1-- q</p><div>A $1</div><div>B $2</div><div>C $3</div>"}
	falseResp := &request.HTTPResponse{StatusCode: 200,
		Text: "<h1>Gifts</h1><p>x&apos; AND 1=2-- q</p><div>No results found</div>"}
	if SameResponseEcho(falseResp, trueResp, falseResp, false,
		"' AND 1=2-- q", "' AND 1=1-- q", "' AND 1=2-- q") {
		t.Error("false page matched the true page after stripping")
	}
}

// Go expands "$name" in a regexp replacement, so a payload containing '$' was
// silently truncated on the paths that splice it in with a replacement
// template. Oracle's (SELECT banner FROM v$version ...) reached the target as
// "v", and the only symptom was an enumeration step that quietly returned
// nothing.
func TestDollarInPayloadSurvivesInjection(t *testing.T) {
	payload := " AND (SELECT banner FROM v$version WHERE ROWNUM=1) IS NOT NULL"
	for _, tc := range []struct {
		name, text, injType string
		param               request.Parameter
	}{
		{"GET", "http://t/x?id=1", "GET", request.Parameter{Key: "id", Value: "1"}},
		{"COOKIE", "Cookie: TrackingId=abc", "COOKIE", request.Parameter{Key: "TrackingId", Value: "abc"}},
		{"HEADER", "X-Client-Id: 1", "HEADER", request.Parameter{Key: "X-Client-Id", Value: "1"}},
	} {
		got := PrepareAttackRequest(tc.text, payload, tc.param, tc.injType, false, false, false, true, "Oracle")
		if !strings.Contains(got, "v$version") {
			t.Errorf("%s: '$' eaten by the replacement template: %q", tc.name, got)
		}
	}
}
