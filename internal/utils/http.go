package utils

import (
	"html"
	"regexp"
	"strings"

	"github.com/SobhanYasami/sqlex/internal/payloads"
	"github.com/SobhanYasami/sqlex/internal/request"
)

var (
	reScript  = regexp.MustCompile(`(?si)<script[^>]*>.*?</script>`)
	reStyle   = regexp.MustCompile(`(?si)<style[^>]*>.*?</style>`)
	reComment = regexp.MustCompile(`(?si)<!--.*?-->`)
	reTag     = regexp.MustCompile(`<[^>]+>`)
	reWS      = regexp.MustCompile(`\s{2,}`)
	reTabs    = regexp.MustCompile(`[\t\n\r]`)
)

// FilterHTML strips script/style/comment/tag content from an HTML page.
// If textOnly, also strips all remaining HTML tags.
func FilterHTML(page string, textOnly bool) string {
	s := reScript.ReplaceAllString(page, " ")
	s = reStyle.ReplaceAllString(s, " ")
	s = reComment.ReplaceAllString(s, " ")
	if textOnly {
		s = reTag.ReplaceAllString(s, " ")
	}
	s = reTabs.ReplaceAllString(s, " ")
	s = reWS.ReplaceAllString(s, " ")
	return strings.TrimSpace(s)
}

// SequenceRatio computes a similarity ratio between two strings using
// set-intersection of tokens, approximating Python's SequenceMatcher.quick_ratio.
func SequenceRatio(a, b string) float64 {
	if a == b {
		return 1.0
	}
	if a == "" && b == "" {
		return 1.0
	}
	if a == "" || b == "" {
		return 0.0
	}
	// Character-level bigrams for better sensitivity than word tokens.
	bigrams := func(s string) map[string]int {
		m := make(map[string]int, len(s))
		for i := 0; i < len(s)-1; i++ {
			k := s[i : i+2]
			m[k]++
		}
		return m
	}
	ba := bigrams(a)
	bb := bigrams(b)
	matches := 0
	for k, ca := range ba {
		if cb, ok := bb[k]; ok {
			if ca < cb {
				matches += ca
			} else {
				matches += cb
			}
		}
	}
	total := len(a) + len(b) - 2
	if total == 0 {
		return 1.0
	}
	ratio := float64(2*matches) / float64(total)
	// round to 3 decimal places
	return float64(int(ratio*1000+0.5)) / 1000
}

// BooleanCheckResult is the output of CheckBooleanResponses.
type BooleanCheckResult struct {
	Vulnerable    bool
	Case          string
	Difference    string
	String        string
	NotString     string
	StatusCode    int
	ContentLength int64
}

// CheckBooleanResponses implements the 6-case boolean injection detection.
// Callers pass RunState fields explicitly to avoid import cycles.
func CheckBooleanResponses(
	base, attackTrue, attackFalse *request.HTTPResponse,
	code int,
	matchString, notMatchString string,
	textOnly bool,
	matchRatio *float64,
	boolCheckOnCT bool,
	boolCTT, boolCTF *int64,
	matchRatioCheck *bool,
	cases []string,
) BooleanCheckResult {
	res := BooleanCheckResult{}

	var w0, w1, w2 string
	if textOnly {
		w0 = FilterHTML(base.FilteredText, true)
		w1 = FilterHTML(attackTrue.FilteredText, true)
		w2 = FilterHTML(attackFalse.FilteredText, true)
	} else {
		w0 = base.Text
		w1 = attackTrue.Text
		w2 = attackFalse.Text
	}

	ratioTrue := SequenceRatio(w0, w1)
	ratioFalse := SequenceRatio(w0, w2)

	if *matchRatio == 0 {
		if ratioFalse >= 0.02 && ratioFalse <= 0.98 {
			*matchRatio = ratioFalse
		}
	}

	scb := base.StatusCode
	sct := attackTrue.StatusCode
	scf := attackFalse.StatusCode
	ctb := base.ContentLength
	ctt := attackTrue.ContentLength
	ctf := attackFalse.ContentLength

	var detectedCases []string

	if code != 0 {
		if code == sct || code == scf {
			res.Vulnerable = true
			res.StatusCode = code
			detectedCases = append(detectedCases, "Status code")
		}
	} else if matchString != "" {
		re := regexp.MustCompile(`(?is)` + regexp.QuoteMeta(matchString))
		if re.MatchString(w1) {
			res.Vulnerable = true
			res.Difference = matchString
			res.String = matchString
			res.NotString = notMatchString
			detectedCases = append(detectedCases, "Page Content")
		} else {
			diff := pageDiff(w1, w2)
			if diff != "" {
				res.Vulnerable = true
				res.Difference = diff
				res.String = diff
				detectedCases = append(detectedCases, "Page Content")
			}
		}
	} else if notMatchString != "" {
		re := regexp.MustCompile(`(?is)` + regexp.QuoteMeta(notMatchString))
		if re.MatchString(w2) {
			res.Vulnerable = true
			res.Difference = notMatchString
			res.NotString = notMatchString
			res.String = matchString
			detectedCases = append(detectedCases, "Page Content")
		}
	} else {
		if boolCheckOnCT {
			if ctt != ctf && ctb == ctt {
				res.Vulnerable = true
				res.ContentLength = ctt
				detectedCases = append(detectedCases, "Content Length")
			} else if ctt != ctf && ctb == ctf {
				res.Vulnerable = true
				res.ContentLength = ctf
				detectedCases = append(detectedCases, "Content Length")
			}
		}
		if ratioTrue != ratioFalse {
			detectedCases = append(detectedCases, "Page Ratio")
			res.Vulnerable = true
		}
		if scb == sct && scb != scf {
			detectedCases = append(detectedCases, "Status Code")
			res.Vulnerable = true
		} else if scb == scf && scb != sct {
			res.Vulnerable = true
			detectedCases = append(detectedCases, "Status Code")
		}
	}

	if len(detectedCases) > 0 {
		res.Case = strings.Join(detectedCases, ", ")
		if scb == 403 || sct == 403 || scf == 403 {
			res.Case = ""
			res.Vulnerable = false
		}
	}

	if res.Case == "Content Length" && boolCTT != nil && boolCTF != nil &&
		*boolCTT == 0 && *boolCTF == 0 {
		*boolCTT = ctt
		*boolCTF = ctf
	}

	if res.Vulnerable && len(cases) > 0 {
		caseParts := splitCases(res.Case)
		res.Vulnerable = slicesEqual(cases, caseParts)
	}

	if res.Vulnerable {
		if res.StatusCode == 0 {
			res.StatusCode = attackTrue.StatusCode
		}
		if res.ContentLength == 0 {
			res.ContentLength = attackTrue.ContentLength
		}
	}

	return res
}

func pageDiff(a, b string) string {
	aWords := strings.Fields(a)
	bSet := make(map[string]struct{}, len(b))
	for _, w := range strings.Fields(b) {
		bSet[w] = struct{}{}
	}
	for _, w := range aWords {
		if _, ok := bSet[w]; !ok && len(w) > 4 {
			return w
		}
	}
	return ""
}

func splitCases(s string) []string {
	parts := strings.Split(s, ",")
	for i, p := range parts {
		parts[i] = strings.TrimSpace(p)
	}
	return parts
}

func slicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// StripPayloadEcho removes any verbatim echo of the payload from a response
// body, so error-based evidence is judged only on what the DBMS *computed*.
//
// PostgreSQL (and MSSQL, and any app that prints the failing statement) quotes
// the offending SQL back in its error text. That echo contains the payload's
// own marker, so a naive substring search reports every syntax error as a
// successful error-based injection -- and attributes the target to whichever
// DBMS the payload was written for.
func StripPayloadEcho(body, payload string) string {
	if payload == "" {
		return body
	}
	out := body
	for _, variant := range []string{
		payload,
		URLDecode(payload),
		html.EscapeString(payload),
		html.EscapeString(URLDecode(payload)),
		escapeNamed(payload),
		escapeNamed(URLDecode(payload)),
	} {
		if variant != "" {
			out = strings.ReplaceAll(out, variant, " ")
		}
	}
	return out
}

// namedEntities is the escaping most template engines emit. Go's
// html.EscapeString writes the numeric forms (&#39;, &#34;) instead, so a
// payload echoed by a Jinja/Twig/ERB-style template does not match any variant
// html.EscapeString produces -- and an echo that is not stripped is an echo
// that gets compared, which is how a reflected payload ends up counted as a
// difference between two pages that are otherwise identical.
var namedEntities = strings.NewReplacer(
	"&", "&amp;",
	"'", "&apos;",
	"\"", "&quot;",
	"<", "&lt;",
	">", "&gt;",
)

func escapeNamed(s string) string { return namedEntities.Replace(s) }

// markerEcho matches the delimited marker error-based payloads carry.
var markerEcho = regexp.MustCompile(`(?is)(?:r0oth3x49|START|Injected)~.*?~END`)

// echoContext is how many characters before a marker are compared when
// deciding whether the marker arrived as DBMS output or as a copy of the
// request. Long enough to carry the payload's own SQL punctuation, short
// enough to survive an echo the app truncated.
const echoContext = 10

// StripEchoedMarkers blanks marker occurrences that arrived as part of a copy
// of the request rather than as something the DBMS computed.
//
// StripPayloadEcho only removes a *verbatim* echo. An application that prints
// its failing statement often prints a truncated one -- PortSwigger's
// visible-error lab cuts the SQL a few characters short -- so the echo no
// longer matches the payload byte for byte and the marker survives into the
// evidence. What still gives it away is the context: in an echo the marker is
// preceded by the payload's own SQL, while in real DBMS output it is preceded
// by the error message ("...varchar value '", "...type numeric: \"").
func StripEchoedMarkers(body, payload string) string {
	if body == "" || payload == "" || !markerEcho.MatchString(payload) {
		return body
	}
	out := []byte(body)
	for _, loc := range markerEcho.FindAllStringIndex(body, -1) {
		start, end := loc[0], loc[1]
		if !markerPrecededBySamePayloadContext(body, payload, body[start:end], start) {
			continue
		}
		for i := start; i < end; i++ {
			out[i] = ' '
		}
	}
	return string(out)
}

// markerPrecededBySamePayloadContext reports whether the marker at idx in body
// is preceded by the same text that precedes it inside the payload.
func markerPrecededBySamePayloadContext(body, payload, marker string, idx int) bool {
	bodyCtx := normalizeEchoContext(body[:idx])
	if bodyCtx == "" {
		return false
	}
	for _, variant := range []string{payload, URLDecode(payload)} {
		for _, at := range allIndexes(variant, marker) {
			if normalizeEchoContext(variant[:at]) == bodyCtx {
				return true
			}
		}
	}
	return false
}

// normalizeEchoContext reduces the tail of a string to a comparable form:
// HTML-unescaped, whitespace removed, lowercased, last echoContext characters.
func normalizeEchoContext(s string) string {
	s = strings.ToLower(html.UnescapeString(s))
	s = strings.Join(strings.Fields(s), "")
	if r := []rune(s); len(r) > echoContext {
		s = string(r[len(r)-echoContext:])
	}
	return s
}

func allIndexes(haystack, needle string) []int {
	var out []int
	for off := 0; ; {
		i := strings.Index(haystack[off:], needle)
		if i < 0 {
			return out
		}
		out = append(out, off+i)
		off += i + 1
	}
}

// SearchPossibleDBMSErrors scans an HTTP response body for known SQL error patterns.
// Returns the first matching DBMS name, or empty string.
func SearchPossibleDBMSErrors(html string) string {
	for dbms, patterns := range payloads.SQLErrors {
		for _, pat := range patterns {
			re, err := regexp.Compile(`(?is)` + pat)
			if err != nil {
				continue
			}
			if re.MatchString(html) {
				return dbms
			}
		}
	}
	return ""
}

// SearchRegex runs a list of patterns against content and returns the first
// named capture group "error_based_response", or empty string.
func SearchRegex(patterns []string, content string) string {
	text := FilterHTML(content, true)
	for _, pat := range patterns {
		re, err := regexp.Compile(pat)
		if err != nil {
			continue
		}
		m := re.FindStringSubmatch(text)
		if m == nil {
			continue
		}
		names := re.SubexpNames()
		for i, name := range names {
			if name == "error_based_response" && i < len(m) && m[i] != "" {
				v := m[i]
				// Trim only the payload's own wrapper characters. Stripping
				// every "(" and "~" would corrupt real data -- a PostgreSQL
				// banner reads "compiled by gcc (Alpine 15.2.0)".
				// The payload wraps the value in its own delimiters -- a "~"
				// marker and, for the CONCAT_WS payloads, the 0x28 "(" used as
				// the separator. Trim those from the ends only: stripping every
				// "(" would corrupt real data, e.g. a PostgreSQL banner reads
				// "compiled by gcc (Alpine 15.2.0)".
				v = strings.Trim(v, "(~")
				v = regexp.MustCompile(`\s+`).ReplaceAllString(v, " ")
				v = strings.TrimSpace(v)
				if v == "" {
					v = "<blank_value>"
				}
				return v
			}
		}
	}
	return ""
}

// blockPatterns match vendor-neutral WAF/IPS block pages. Used to feed the
// throttle so a scan backs off instead of burning the source IP.
var blockPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(access|request)\s+(is\s+)?(denied|blocked|forbidden|rejected)`),
	regexp.MustCompile(`(?i)your request (has been|was) blocked`),
	regexp.MustCompile(`(?i)malicious (request|activity|payload)`),
	regexp.MustCompile(`(?i)(web application firewall|security policy)`),
	regexp.MustCompile(`(?i)attention required|cloudflare ray id|incapsula incident id`),
	regexp.MustCompile(`(?i)the requested url was rejected`),
	regexp.MustCompile(`(?i)rate ?limit|too many requests`),
}

// LooksBlocked reports whether a response is a WAF block or rate-limit page.
// Only the first 8KB is inspected; block pages are always small and early.
func LooksBlocked(status int, body string) bool {
	switch status {
	case 403, 406, 419, 429, 503, 509:
	default:
		return false
	}
	if len(body) > 8192 {
		body = body[:8192]
	}
	for _, re := range blockPatterns {
		if re.MatchString(body) {
			return true
		}
	}
	// A bare 429 is a rate limit even without a recognisable body.
	return status == 429
}

// SameResponse reports whether candidate is the reference page rather than the
// other page. It is deliberately stricter than CheckBooleanResponses: a
// candidate that merely differs from both (a DBMS error page, for instance)
// matches neither.
//
// This is what keeps DBMS fingerprinting honest — comparing "did anything
// change" instead of "did it change into the TRUE page" is how a scanner ends
// up reporting PostgreSQL for a MySQL back end.
func SameResponse(candidate, reference, other *request.HTTPResponse, textOnly bool) bool {
	return SameResponseEcho(candidate, reference, other, textOnly, "", "", "")
}

// SameResponseEcho is SameResponse for targets that echo the injected value
// back into the page. Each response is normalised with its *own* payload
// removed, so the comparison sees the page the query produced rather than the
// payload that produced it.
//
// Without this, similarity is measured between pages that differ by the
// payload text as well as by the data, and on a small page the payload is a
// large fraction of it: a 660-character page carrying a 40-character probe
// scores about 0.97 against a page carrying a 23-character one. That is under
// the 0.98 floor below, so every DBMS probe is rejected, fingerprinting
// returns nothing, and a boolean finding that was already differentially
// confirmed is thrown away as a false positive.
func SameResponseEcho(
	candidate, reference, other *request.HTTPResponse,
	textOnly bool,
	candPayload, refPayload, otherPayload string,
) bool {
	if candidate == nil || reference == nil || other == nil {
		return false
	}
	if candidate.StatusCode != reference.StatusCode {
		return false
	}
	norm := func(r *request.HTTPResponse, payload string) string {
		body := r.Text
		if textOnly {
			body = r.FilteredText
		}
		return FilterHTML(StripPayloadEcho(body, payload), true)
	}
	c := norm(candidate, candPayload)
	ref := norm(reference, refPayload)
	oth := norm(other, otherPayload)
	toRef := SequenceRatio(c, ref)
	toOther := SequenceRatio(c, oth)
	// Near-identical to the reference, and closer to it than to the opposite
	// page. The 0.98 floor tolerates per-request noise (timestamps, CSRF
	// tokens) without tolerating a different page.
	return toRef >= 0.98 && toRef > toOther
}

// BooleanDecide classifies a response by which of the two known reference
// pages it resembles more closely.
//
// The "Page Ratio" case in CheckBooleanResponses only asks whether the true
// and false pages differ from the base page by different amounts. That is a
// sound *detection* test but a useless *inference* test: on a target that
// reflects the injected payload back into the response, every payload produces
// a slightly different page, so the strict inequality holds for every request
// and every inference answer comes back true. Deciding by nearest reference
// instead is stable under reflection — the reflected fragment is small next to
// the structural difference between a true page and a false page — and it is
// direction-agnostic, so it works for OR-based vectors (where the *false* page
// is the one that matches the base) as well as AND-based ones.
//
// ok is false when the two references are not themselves separable, or when
// the response is equidistant from both; callers should fall back to the
// detection-time comparison in that case.
func BooleanDecide(trueRef, falseRef, resp *request.HTTPResponse, textOnly bool) (hit bool, ok bool) {
	if trueRef == nil || falseRef == nil || resp == nil {
		return false, false
	}
	page := func(r *request.HTTPResponse) string {
		if textOnly {
			return FilterHTML(r.FilteredText, true)
		}
		return r.Text
	}
	// A response the WAF blocked resembles neither reference in any meaningful
	// way; scoring it against them would call the nearer one an answer. Leave
	// those to the detection comparison, which refuses on a 403.
	if resp.StatusCode != trueRef.StatusCode && resp.StatusCode != falseRef.StatusCode {
		return false, false
	}
	wt, wf, wr := page(trueRef), page(falseRef), page(resp)
	if wt == "" || wf == "" || wr == "" {
		return false, false
	}
	if SequenceRatio(wt, wf) >= 0.99 {
		return false, false // references indistinguishable
	}
	rt := SequenceRatio(wr, wt)
	rf := SequenceRatio(wr, wf)
	if rt == rf {
		return false, false
	}
	return rt > rf, true
}
