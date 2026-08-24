package utils

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// URLDecode decodes a URL-encoded string.
func URLDecode(s string) string {
	decoded, err := url.QueryUnescape(strings.ReplaceAll(s, "+", "%2B"))
	if err != nil {
		return s
	}
	return decoded
}

// URLEncode URL-encodes a string byte-wise, preserving any %XX sequence that
// is already present.
//
// Preservation matters for tamper scripts: several of them (charencode,
// space2randomblank, symboliclogical, apostrophemask, ...) deliberately emit
// percent-encoding, and decoding-then-re-encoding would either double-encode
// it or, for non-UTF-8 bytes such as the %bf of the GBK quote trick, corrupt
// it into U+FFFD. isPayload selects the stricter safe set used for injected
// values.
//
// Note: '+' is always escaped to %2B, so the space2plus tamper only has an
// effect together with --skip-urlencode.
func URLEncode(s, injectionType string, isMultipart bool, isPayload bool) string {
	if s == "" {
		return s
	}
	safe := "/=*?&:;,+"
	if isPayload {
		safe = ""
	}
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		// Pass through an existing percent-escape untouched.
		if c == '%' && i+2 < len(s) && isHexDigit(s[i+1]) && isHexDigit(s[i+2]) {
			sb.WriteString(s[i : i+3])
			i += 2
			continue
		}
		if strings.IndexByte(safe, c) >= 0 || isAlphanumSafe(rune(c)) {
			sb.WriteByte(c)
			continue
		}
		sb.WriteString(fmt.Sprintf("%%%02X", c))
	}
	return sb.String()
}

func isHexDigit(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func isAlphanumSafe(r rune) bool {
	return (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') ||
		r == '-' || r == '_' || r == '.' || r == '~'
}

// SplitCaseList splits a comma-separated list of boolean-detection case names.
// Unlike ToList it preserves spaces *inside* an item, so "Content Length, Page
// Ratio" round-trips to ["Content Length", "Page Ratio"] and stays comparable
// with the case string CheckBooleanResponses builds.
func SplitCaseList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// ToList splits a comma-separated column list.
func ToList(columns string) []string {
	re := regexp.MustCompile(` +`)
	s := re.ReplaceAllString(columns, "")
	parts := strings.Split(s, ",")
	var out []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

var dbmsDict = map[string]string{
	"mysql":              "MySQL",
	"mssql":              "Microsoft SQL Server",
	"mssqlserver":        "Microsoft SQL Server",
	"microsoftsqlserver": "Microsoft SQL Server",
	"pgsql":              "PostgreSQL",
	"postgres":           "PostgreSQL",
	"postgresql":         "PostgreSQL",
	"oracle":             "Oracle",
	"access":             "Microsoft Access",
	"db2":                "IBM DB2",
	"sqlite":             "SQLite",
	"sybase":             "Sybase",
	"maxdb":              "SAP MaxDB",
	"hsqldb":             "HSQLDB",
	"informix":           "Informix",
}

// DBMSFullName converts a short DBMS name to the canonical full name.
func DBMSFullName(dbms string) string {
	if dbms == "" {
		return ""
	}
	if v, ok := dbmsDict[strings.ToLower(dbms)]; ok {
		return v
	}
	return dbms
}

// CleanupOffsetPayload removes LIMIT/OFFSET from a query and adds the given offset.
func CleanupOffsetPayload(query string, offset int) string {
	re := regexp.MustCompile(`(?i)\s+LIMIT\s+\d+\s*,\s*\d+|\s+OFFSET\s+\d+`)
	q := re.ReplaceAllString(query, "")
	return q
}

// DBMSEncoding wraps a query value in DBMS-specific encoding/cast functions.
func DBMSEncoding(value, backend string, isString bool) string {
	switch backend {
	case "MySQL":
		if isString {
			return "CAST(" + value + " AS NCHAR)"
		}
		return value
	case "Microsoft SQL Server":
		if isString {
			return "CAST(" + value + " AS NVARCHAR(4000))"
		}
		return value
	case "PostgreSQL":
		if isString {
			return "CAST(" + value + " AS VARCHAR(10000))"
		}
		return value
	case "Oracle":
		if isString {
			return "CAST(" + value + " AS NVARCHAR2(4000))"
		}
		return value
	}
	return value
}
