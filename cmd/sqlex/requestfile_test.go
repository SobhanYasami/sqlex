package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/SobhanYasami/sqlex/internal/config"
)

func writeTemp(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadRequestFile(t *testing.T) {
	// CRLF, the way Burp writes it
	raw := "POST /mysql/search HTTP/1.1\r\n" +
		"Host: 127.0.0.1:8000\r\n" +
		"User-Agent: Mozilla/5.0\r\n" +
		"Cookie: sess=abc\r\n" +
		"Content-Type: application/x-www-form-urlencoded\r\n" +
		"Content-Length: 7\r\n" +
		"\r\n" +
		"q=Mouse"
	cfg := config.DefaultConfig()
	if err := loadRequestFile(cfg, writeTemp(t, "req.txt", raw)); err != nil {
		t.Fatal(err)
	}
	if cfg.URL != "http://127.0.0.1:8000/mysql/search" {
		t.Errorf("URL = %q", cfg.URL)
	}
	if cfg.Data != "q=Mouse" {
		t.Errorf("Data = %q", cfg.Data)
	}
	// Cookie has its own injection type; leaving it in the header block would
	// present the same parameter twice.
	if cfg.Cookie != "sess=abc" {
		t.Errorf("Cookie = %q", cfg.Cookie)
	}
	if cfg.Headers.Get("Cookie") != "" || cfg.Headers.Get("Host") != "" {
		t.Errorf("Cookie/Host left in headers: %v", cfg.Headers)
	}
	// Content-Length is recomputed per request; a stale one truncates the body.
	if cfg.Headers.Get("Content-Length") != "" {
		t.Errorf("Content-Length was kept: %v", cfg.Headers)
	}
	if cfg.Headers.Get("User-Agent") != "Mozilla/5.0" {
		t.Errorf("User-Agent = %q", cfg.Headers.Get("User-Agent"))
	}
}

func TestLoadRequestFileForceSSL(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.ForceSSL = true
	raw := "GET /x?id=1 HTTP/1.1\nHost: target\n\n"
	if err := loadRequestFile(cfg, writeTemp(t, "g.txt", raw)); err != nil {
		t.Fatal(err)
	}
	if cfg.URL != "https://target/x?id=1" {
		t.Errorf("URL = %q", cfg.URL)
	}
}

func TestLoadRequestFileNeedsHost(t *testing.T) {
	cfg := config.DefaultConfig()
	if err := loadRequestFile(cfg, writeTemp(t, "n.txt", "GET /x HTTP/1.1\n\n")); err == nil {
		t.Fatal("expected an error when no Host header is present")
	}
}

func TestLoadBulkTargets(t *testing.T) {
	p := writeTemp(t, "targets.txt", "http://a/?id=1\n\n# a comment\n  http://b/?id=2  \n")
	got, err := loadBulkTargets(p)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"http://a/?id=1", "http://b/?id=2"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("got %q, want %q", got, want)
	}
	if _, err := loadBulkTargets(writeTemp(t, "empty.txt", "\n# nothing\n")); err == nil {
		t.Fatal("expected an error for a file with no targets")
	}
}
