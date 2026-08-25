package main

import (
	"bufio"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/SobhanYasami/sqlex/internal/config"
)

// loadRequestFile fills cfg from a raw HTTP request saved by Burp/ZAP
// ("Copy to file" / "Save item"). The request line supplies the method and
// path, the Host header supplies the authority, and everything after the blank
// line is the body.
func loadRequestFile(cfg *config.Config, path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read request file: %w", err)
	}
	// Tolerate both CRLF (what Burp writes) and LF.
	text := strings.ReplaceAll(string(raw), "\r\n", "\n")

	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)

	var requestLine string
	for sc.Scan() {
		if line := strings.TrimSpace(sc.Text()); line != "" {
			requestLine = line
			break
		}
	}
	parts := strings.Fields(requestLine)
	if len(parts) < 2 {
		return fmt.Errorf("request file: malformed request line %q", requestLine)
	}
	method, target := strings.ToUpper(parts[0]), parts[1]

	headers := make(http.Header)
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			break // end of header block; the rest is the body
		}
		idx := strings.Index(line, ":")
		if idx < 0 {
			continue
		}
		headers.Add(strings.TrimSpace(line[:idx]), strings.TrimSpace(line[idx+1:]))
	}
	var body strings.Builder
	for sc.Scan() {
		if body.Len() > 0 {
			body.WriteString("\n")
		}
		body.WriteString(sc.Text())
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("request file: %w", err)
	}

	host := headers.Get("Host")
	if host == "" {
		return fmt.Errorf("request file: no Host header, cannot build target URL")
	}
	// An absolute-form request line already carries the scheme and authority.
	url := target
	if !strings.HasPrefix(strings.ToLower(target), "http://") &&
		!strings.HasPrefix(strings.ToLower(target), "https://") {
		scheme := "http"
		if cfg.ForceSSL || strings.HasSuffix(host, ":443") {
			scheme = "https"
		}
		if !strings.HasPrefix(target, "/") {
			target = "/" + target
		}
		url = scheme + "://" + host + target
	}

	cfg.URL = url
	if data := strings.TrimRight(body.String(), "\n"); data != "" {
		cfg.Data = data
	}
	if c := headers.Get("Cookie"); c != "" && cfg.Cookie == "" {
		cfg.Cookie = c
	}
	// Host is derived from the URL, and Cookie has its own flag and its own
	// injection type; keeping either here would duplicate the parameter.
	headers.Del("Host")
	headers.Del("Cookie")
	headers.Del("Content-Length") // recomputed per request
	if cfg.Headers == nil {
		cfg.Headers = headers
	} else {
		for k, vs := range headers {
			if cfg.Headers.Get(k) == "" {
				cfg.Headers[k] = vs
			}
		}
	}
	if method == "POST" && cfg.Data == "" {
		cfg.Data = " " // force a POST even with an empty body
	}
	return nil
}

// loadBulkTargets reads one URL per line, skipping blanks and # comments.
func loadBulkTargets(path string) ([]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read bulk file: %w", err)
	}
	var out []string
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("bulk file %s contains no targets", path)
	}
	return out, nil
}
