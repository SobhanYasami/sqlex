package waf

import (
	"net/http"
	"testing"
)

func hdr(pairs ...string) http.Header {
	h := make(http.Header)
	for i := 0; i+1 < len(pairs); i += 2 {
		h.Add(pairs[i], pairs[i+1])
	}
	return h
}

func TestIdentifyCloudflare(t *testing.T) {
	res := Identify(200, hdr(), "<html>ok</html>",
		403, hdr("Server", "cloudflare", "CF-RAY", "7f0e-FRA"),
		"Attention Required! Cloudflare Ray ID: 7f0e")
	if !res.Detected || res.Name != "Cloudflare" {
		t.Fatalf("got %+v", res)
	}
	if len(res.Tampers) == 0 {
		t.Fatal("no tamper chain suggested")
	}
}

func TestIdentifyByCookie(t *testing.T) {
	res := Identify(200, hdr(), "ok",
		403, hdr("Set-Cookie", "incap_ses_123=abc; path=/"), "Request blocked")
	if !res.Detected || res.Name != "Imperva Incapsula" {
		t.Fatalf("got %+v", res)
	}
}

// A clean target must not be reported as protected.
func TestIdentifyNoWAF(t *testing.T) {
	res := Identify(200, hdr("Server", "nginx"), "<html>catalogue</html>",
		200, hdr("Server", "nginx"), "<html>catalogue</html>")
	if res.Detected || res.Blocked {
		t.Fatalf("false positive: %+v", res)
	}
}

// An unbranded block page still has to raise the alarm.
func TestIdentifyUnknownBlock(t *testing.T) {
	res := Identify(200, hdr(), "<html>ok</html>",
		403, hdr(), "Your request was blocked by our security policy")
	if !res.Blocked {
		t.Fatalf("unbranded block missed: %+v", res)
	}
	if res.Detected {
		t.Fatal("should not claim a vendor it cannot see")
	}
}

// A baseline that already contains the words must not turn into a detection.
func TestIdentifyIgnoresBaselineText(t *testing.T) {
	body := "Access denied: please log in"
	res := Identify(403, hdr(), body, 403, hdr(), body)
	if res.Blocked {
		t.Fatalf("baseline text treated as block: %+v", res)
	}
}

func TestSuggestTampersFallback(t *testing.T) {
	if got := SuggestTampers("nonexistent"); len(got) == 0 {
		t.Fatal("expected a default chain")
	}
	if got := SuggestTampers("Cloudflare"); len(got) == 0 {
		t.Fatal("expected the Cloudflare chain")
	}
}
