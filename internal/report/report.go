// Package report emits machine-readable findings (JSONL) and a
// submission-ready proof of concept, so sqlex output can be piped straight
// into a triage pipeline or pasted into a bug bounty report.
package report

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"
)

// Finding is one confirmed injection, serialised one-per-line as JSON.
type Finding struct {
	Timestamp  string   `json:"timestamp"`
	Tool       string   `json:"tool"`
	Version    string   `json:"version"`
	Target     string   `json:"target"`
	Host       string   `json:"host"`
	Method     string   `json:"method"`
	Parameter  string   `json:"parameter"`
	ParamType  string   `json:"parameter_type"`
	Technique  string   `json:"technique"`
	Title      string   `json:"title"`
	DBMS       string   `json:"dbms"`
	Payload    string   `json:"payload"`
	Vector     string   `json:"vector"`
	Tampers    []string `json:"tampers,omitempty"`
	WAF        string   `json:"waf,omitempty"`
	Confidence string   `json:"confidence"`
	Severity   string   `json:"severity"`
	CVSS       string   `json:"cvss"`
	CWE        string   `json:"cwe"`
	Evidence   string   `json:"evidence,omitempty"`
	OOBDomain  string   `json:"oob_domain,omitempty"`
	CurlPoC    string   `json:"curl_poc"`
	// CurlControl is the matched control request (a condition that is false
	// instead of true). A boolean-blind report is only convincing as a pair:
	// same request, one bit flipped, two different responses.
	CurlControl string  `json:"curl_poc_control,omitempty"`
	SecondURL   string  `json:"second_order_url,omitempty"`
	Requests    int64   `json:"requests"`
	ElapsedSecs float64 `json:"elapsed_seconds"`
}

// New fills the fixed fields of a finding.
func New(version string) Finding {
	return Finding{
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Tool:      "sqlex",
		Version:   version,
		Severity:  "high",
		CVSS:      "9.8 (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)",
		CWE:       "CWE-89: Improper Neutralization of Special Elements used in an SQL Command",
	}
}

// Append writes the finding as one JSON line to path, creating it if needed.
func Append(path string, f Finding) error {
	if path == "" {
		return nil
	}
	fh, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open %s: %w", path, err)
	}
	defer fh.Close()
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	if _, err := fh.Write(append(b, '\n')); err != nil {
		return err
	}
	return nil
}

// Curl renders a reproducible curl command for the injected request.
func Curl(method, rawURL, data string, headers http.Header) string {
	var sb strings.Builder
	sb.WriteString("curl -sS -k -i")
	if method != "" && method != "GET" {
		sb.WriteString(" -X " + method)
	}
	keys := make([]string, 0, len(headers))
	for k := range headers {
		switch http.CanonicalHeaderKey(k) {
		case "Content-Length", "Host", "Accept-Encoding":
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range headers[k] {
			sb.WriteString(" -H " + shellQuote(k+": "+v))
		}
	}
	if data != "" {
		sb.WriteString(" --data-raw " + shellQuote(data))
	}
	sb.WriteString(" " + shellQuote(rawURL))
	return sb.String()
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// Host extracts the hostname from a URL for grouping findings.
func Host(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return u.Host
}

// Markdown renders a submission-ready report body.
func Markdown(f Finding) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "# SQL Injection in `%s` parameter (%s)\n\n", f.Parameter, f.Host)
	fmt.Fprintf(&sb, "**Severity:** %s  \n**CVSS 3.1:** %s  \n**CWE:** %s  \n**Confidence:** %s\n\n",
		f.Severity, f.CVSS, f.CWE, f.Confidence)

	sb.WriteString("## Summary\n\n")
	fmt.Fprintf(&sb, "The `%s` %s parameter of `%s` is vulnerable to %s SQL injection. "+
		"User input reaches the SQL query without parameterisation, allowing an unauthenticated "+
		"attacker to read arbitrary data from the %s back-end.\n\n",
		f.Parameter, f.ParamType, f.Target, f.Technique, f.DBMS)

	sb.WriteString("## Steps to Reproduce\n\n")
	step := 1
	fmt.Fprintf(&sb, "%d. Send the request with a **true** condition injected:\n\n```bash\n%s\n```\n\n", step, f.CurlPoC)
	step++
	if f.CurlControl != "" {
		fmt.Fprintf(&sb, "%d. Send the identical request with a **false** condition — one bit of the "+
			"injected expression flipped, everything else unchanged:\n\n```bash\n%s\n```\n\n",
			step, f.CurlControl)
		step++
		fmt.Fprintf(&sb, "%d. The two responses differ. Because the only difference between the "+
			"requests is the truth value of an SQL expression, the expression is being "+
			"evaluated by the database.\n\n", step)
		step++
	}
	if f.SecondURL != "" {
		fmt.Fprintf(&sb, "%d. The payload is stored by the first request and executed when `%s` is "+
			"rendered — this is a second-order injection; the response to the injected "+
			"request itself looks normal.\n\n", step, f.SecondURL)
		step++
	}
	fmt.Fprintf(&sb, "%d. The injected expression is:\n\n```sql\n%s\n```\n\n", step, f.Payload)
	step++
	if f.Evidence != "" {
		fmt.Fprintf(&sb, "%d. Observed evidence: %s\n\n", step, f.Evidence)
		step++
	}
	if f.OOBDomain != "" {
		fmt.Fprintf(&sb, "%d. The database server issued an out-of-band lookup for `%s`, proving the "+
			"injected SQL executed on the back-end even though the HTTP response is "+
			"unchanged.\n\n", step, f.OOBDomain)
	}

	sb.WriteString("## Reproduction with sqlex\n\n```bash\n")
	fmt.Fprintf(&sb, "sqlex -u %s --dbms \"%s\" --technique %s", shellQuote(f.Target), f.DBMS, techniqueFlag(f.Technique))
	if len(f.Tampers) > 0 {
		fmt.Fprintf(&sb, " --tamper %s", strings.Join(f.Tampers, ","))
	}
	sb.WriteString(" --banner --current-user --current-db -b\n```\n\n")

	sb.WriteString("## Impact\n\n")
	sb.WriteString("An attacker can enumerate and exfiltrate the contents of the database, " +
		"including any credentials, session material, and personal data it holds. " +
		"Depending on the privileges of the database account, this can be escalated to " +
		"file read/write on the database host and, with stacked queries or " +
		"`COPY ... TO PROGRAM` / `xp_cmdshell`, to remote code execution.\n\n")

	if f.WAF != "" {
		fmt.Fprintf(&sb, "> Note: a WAF (%s) is deployed in front of the endpoint. It was bypassed "+
			"using the following payload transformations: `%s`. The WAF should not be treated "+
			"as a mitigation.\n\n", f.WAF, strings.Join(f.Tampers, ", "))
	}

	sb.WriteString("## Remediation\n\n")
	sb.WriteString("Use parameterised queries (prepared statements) for every query that " +
		"incorporates user input. Where the untrusted value is an identifier rather than a " +
		"literal, validate it against an allow-list. Escaping and WAF filtering are not " +
		"sufficient mitigations. Additionally, run the application's database account with " +
		"the least privilege required.\n")

	return sb.String()
}

func techniqueFlag(technique string) string {
	switch {
	case strings.Contains(technique, "boolean"):
		return "B"
	case strings.Contains(technique, "error"):
		return "E"
	case strings.Contains(technique, "time"), strings.Contains(technique, "stacked"):
		return "T"
	case strings.Contains(technique, "out-of-band"):
		return "O"
	}
	return "BET"
}

// WriteMarkdown writes the markdown report to path.
func WriteMarkdown(path string, f Finding) error {
	if path == "" {
		return nil
	}
	return os.WriteFile(path, []byte(Markdown(f)), 0o600)
}
