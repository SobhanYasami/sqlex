package report

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCurlQuoting(t *testing.T) {
	h := make(http.Header)
	h.Set("Cookie", "sess=it's")
	h.Set("Content-Length", "10") // must be dropped: curl sets it itself
	got := Curl("POST", "http://t/x?id=1'", "a=b", h)
	if strings.Contains(got, "Content-Length") {
		t.Fatalf("Content-Length not dropped: %s", got)
	}
	if !strings.Contains(got, `'\''`) {
		t.Fatalf("single quote not escaped: %s", got)
	}
	if !strings.Contains(got, "-X POST") || !strings.Contains(got, "--data-raw") {
		t.Fatalf("method/body missing: %s", got)
	}
}

func TestCurlGetOmitsMethod(t *testing.T) {
	if got := Curl("GET", "http://t/x", "", nil); strings.Contains(got, "-X GET") {
		t.Fatalf("redundant -X GET: %s", got)
	}
}

func TestAppendWritesJSONL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f.jsonl")
	f := New("1.2.3")
	f.Target = "http://t/x?id=1"
	f.Parameter = "id"
	for i := 0; i < 2; i++ {
		if err := Append(path, f); err != nil {
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 JSON lines, got %d", len(lines))
	}
	if !strings.Contains(lines[0], `"cwe"`) {
		t.Fatalf("finding missing fixed fields: %s", lines[0])
	}
}

func TestAppendNoPathIsNoop(t *testing.T) {
	if err := Append("", New("1")); err != nil {
		t.Fatal(err)
	}
}

func TestMarkdownIncludesControlRequest(t *testing.T) {
	f := New("1")
	f.Parameter = "id"
	f.Technique = "boolean-based blind"
	f.DBMS = "MySQL"
	f.CurlPoC = "curl true"
	f.CurlControl = "curl false"
	md := Markdown(f)
	for _, want := range []string{"curl true", "curl false", "CWE-89", "Remediation", "parameterised"} {
		if !strings.Contains(md, want) {
			t.Fatalf("markdown missing %q:\n%s", want, md)
		}
	}
}

func TestHost(t *testing.T) {
	if got := Host("https://x.example.com:8443/a?b=1"); got != "x.example.com:8443" {
		t.Fatalf("got %q", got)
	}
}
