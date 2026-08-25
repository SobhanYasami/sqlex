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
	CurlControl string `json:"curl_poc_control,omitempty"`
	SecondURL   string `json:"second_order_url,omitempty"`
	// Invocation is the command line that produced this finding, with
	// credential-bearing values redacted.
	Invocation  string  `json:"invocation,omitempty"`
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
	if f.Invocation != "" {
		// The command actually run, not a reconstruction of it. A reader who
		// cannot reproduce the finding with the exact invocation has learned
		// something; one who cannot reproduce it with a plausible-looking
		// command that was never executed has learned nothing.
		sb.WriteString(f.Invocation)
	} else {
		fmt.Fprintf(&sb, "sqlex -u %s --dbms \"%s\" --technique %s", shellQuote(f.Target), f.DBMS, techniqueFlag(f.Technique))
		if len(f.Tampers) > 0 {
			fmt.Fprintf(&sb, " --tamper %s", strings.Join(f.Tampers, ","))
		}
		sb.WriteString(" --banner --current-user --current-db -b")
	}
	sb.WriteString("\n```\n")
	if strings.Contains(f.Invocation, redactedMarker) {
		sb.WriteString("\n> Credential-bearing arguments are shown as `" + redactedMarker +
			"`; substitute your own to reproduce.\n")
	}
	sb.WriteString("\n")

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

// redactedMarker replaces the value of any argument that carries a credential.
const redactedMarker = "<redacted>"

// secretFlags are flags whose value is a credential by definition. Their
// values never reach a report: a report is written to be sent to someone else,
// and a session cookie pasted into a vendor ticket is a second vulnerability.
var secretFlags = map[string]bool{
	"--cookie":     true,
	"--oast-token": true,
}

// secretHeaders are header names whose value is redacted when passed with -H.
var secretHeaders = []string{
	"authorization", "cookie", "proxy-authorization",
	"x-api-key", "x-auth-token", "x-access-token", "x-csrf-token", "api-key",
}

// Invocation renders argv as a reproducible shell command with credentials
// removed. Flag values are redacted whole; -H values are redacted only past
// the header name, so the reader still knows which header was needed.
func Invocation(args []string) string {
	if len(args) == 0 {
		return ""
	}
	out := []string{"sqlex"}
	for i := 1; i < len(args); i++ {
		a := args[i]

		// --flag=value
		if strings.HasPrefix(a, "-") && strings.Contains(a, "=") {
			name, val, _ := strings.Cut(a, "=")
			switch {
			case secretFlags[name]:
				out = append(out, name+"="+redactedMarker)
			case isHeaderFlag(name):
				out = append(out, name+"="+shellQuote(redactHeader(val)))
			default:
				out = append(out, name+"="+shellQuote(val))
			}
			continue
		}

		// --flag value
		if secretFlags[a] || isHeaderFlag(a) || a == "--proxy" {
			out = append(out, a)
			if i+1 < len(args) {
				i++
				switch {
				case isHeaderFlag(a):
					out = append(out, shellQuote(redactHeader(args[i])))
				case a == "--proxy":
					out = append(out, shellQuote(redactProxy(args[i])))
				default:
					out = append(out, redactedMarker)
				}
			}
			continue
		}

		if strings.HasPrefix(a, "-") {
			out = append(out, a)
			continue
		}
		out = append(out, shellQuote(a))
	}
	return strings.Join(out, " ")
}

func isHeaderFlag(name string) bool { return name == "-H" || name == "--headers" }

// redactHeader keeps "Authorization:" and drops what follows it. Headers are
// newline-separated in a single argument.
func redactHeader(v string) string {
	lines := strings.Split(v, "\n")
	for i, line := range lines {
		name, _, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(name))
		for _, secret := range secretHeaders {
			if key == secret {
				lines[i] = strings.TrimSpace(name) + ": " + redactedMarker
				break
			}
		}
	}
	return strings.Join(lines, "\n")
}

// redactProxy strips userinfo from a proxy URL, keeping the host so the reader
// knows a proxy was in the path.
func redactProxy(v string) string {
	u, err := url.Parse(v)
	if err != nil || u.User == nil {
		return v
	}
	u.User = url.User(redactedMarker)
	return u.String()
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
