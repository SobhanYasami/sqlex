package utils

import (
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
