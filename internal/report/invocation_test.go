package report

import (
	"strings"
	"testing"
)

// The report used to print a plausible-looking command that was never run.
// It now prints the one that was.
func TestInvocationEchoesTheRealCommand(t *testing.T) {
	got := Invocation([]string{
		"/usr/local/bin/sqlex", "-u", "https://t/filter?category=Pets",
		"-b", "--threads", "8", "-D", "PETER", "-T", "USERS", "--dump",
	})
	want := "sqlex -u 'https://t/filter?category=Pets' -b --threads '8' " +
		"-D 'PETER' -T 'USERS' --dump"
	if got != want {
		t.Fatalf("\n got  %s\n want %s", got, want)
	}
}

// A report is written to be sent to someone else. A session cookie pasted into
// a vendor ticket is a second vulnerability, not a reproduction step.
func TestInvocationRedactsCredentialFlags(t *testing.T) {
	for _, args := range [][]string{
		{"sqlex", "-u", "https://t/x", "--cookie", "session=abcdef123456"},
		{"sqlex", "-u", "https://t/x", "--cookie=session=abcdef123456"},
		{"sqlex", "-u", "https://t/x", "--oast-token", "tok_live_secret"},
		{"sqlex", "-u", "https://t/x", "--oast-token=tok_live_secret"},
	} {
		got := Invocation(args)
		if !strings.Contains(got, redactedMarker) {
			t.Errorf("%v: no redaction marker in %q", args, got)
		}
		for _, secret := range []string{"abcdef123456", "tok_live_secret"} {
			if strings.Contains(got, secret) {
				t.Errorf("%v: secret leaked into %q", args, got)
			}
		}
	}
}

// The header name survives so the reader knows which header was needed; only
// the value goes.
func TestInvocationRedactsHeaderValuesButKeepsNames(t *testing.T) {
	got := Invocation([]string{"sqlex", "-u", "https://t/x", "-H",
		"Authorization: Bearer supersecret\nX-Trace-Id: 42"})
	if strings.Contains(got, "supersecret") {
		t.Fatalf("bearer token leaked: %q", got)
	}
	if !strings.Contains(got, "Authorization: "+redactedMarker) {
		t.Errorf("header name not preserved: %q", got)
	}
	// A header that is not a credential is left alone -- redacting everything
	// would make the command unreproducible for no gain.
	if !strings.Contains(got, "X-Trace-Id: 42") {
		t.Errorf("non-secret header was redacted: %q", got)
	}
}

func TestInvocationStripsProxyUserinfoButKeepsHost(t *testing.T) {
	got := Invocation([]string{"sqlex", "-u", "https://t/x", "--proxy", "http://bob:hunter2@127.0.0.1:8080"})
	if strings.Contains(got, "hunter2") {
		t.Fatalf("proxy password leaked: %q", got)
	}
	if !strings.Contains(got, "127.0.0.1:8080") {
		t.Errorf("proxy host lost: %q", got)
	}
	// A proxy with no credentials is untouched.
	if got := Invocation([]string{"sqlex", "--proxy", "http://127.0.0.1:8080"}); !strings.Contains(got, "http://127.0.0.1:8080") {
		t.Errorf("plain proxy rewritten: %q", got)
	}
}

func TestMarkdownUsesTheRealInvocationAndFlagsRedaction(t *testing.T) {
	f := New("test")
	f.Parameter, f.Host, f.Target = "category", "t", "https://t/filter?category=Pets"
	f.Technique, f.DBMS, f.Payload = "boolean-based blind", "PostgreSQL", "' AND 1=1--"
	f.CurlPoC = "curl 'https://t/x'"
	f.Invocation = "sqlex -u 'https://t/x' --cookie " + redactedMarker

	md := Markdown(f)
	if !strings.Contains(md, "sqlex -u 'https://t/x' --cookie "+redactedMarker) {
		t.Error("real invocation missing from report")
	}
	if !strings.Contains(md, "substitute your own to reproduce") {
		t.Error("redaction note missing when the invocation was redacted")
	}
	// No redaction, no note.
	f.Invocation = "sqlex -u 'https://t/x' -b"
	if strings.Contains(Markdown(f), "substitute your own") {
		t.Error("redaction note shown on a command with nothing redacted")
	}
}

// Older findings have no invocation recorded; the report must still render.
func TestMarkdownFallsBackWhenNoInvocationRecorded(t *testing.T) {
	f := New("test")
	f.Parameter, f.Host, f.Target = "id", "t", "https://t/x?id=1"
	f.Technique, f.DBMS = "boolean-based blind", "MySQL"
	f.CurlPoC = "curl 'https://t/x'"
	md := Markdown(f)
	if !strings.Contains(md, "sqlex -u 'https://t/x?id=1'") {
		t.Errorf("fallback command missing:\n%s", md)
	}
}

// "resumed from session" describes the run, not the target. It must not be the
// evidence a triager is asked to check.
func TestMarkdownEvidenceIsAboutTheTargetNotTheRun(t *testing.T) {
	f := New("test")
	f.Parameter, f.Host, f.Target = "category", "t", "https://t/x"
	f.Technique, f.DBMS = "boolean-based blind", "PostgreSQL"
	f.CurlPoC = "curl 'https://t/x'"
	f.Evidence = "true/false pair differentiated by Page Ratio; 5 independent arithmetic conditions reproduced the split"
	md := Markdown(f)
	if strings.Contains(strings.ToLower(md), "resumed from session") {
		t.Errorf("resume note leaked into the report:\n%s", md)
	}
	if !strings.Contains(md, "Page Ratio") {
		t.Error("detection-time evidence missing from the report")
	}
}
