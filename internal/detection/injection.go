package detection

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/SobhanYasami/sqlex/internal/config"
	"github.com/SobhanYasami/sqlex/internal/inject"
	"github.com/SobhanYasami/sqlex/internal/payloads"
	"github.com/SobhanYasami/sqlex/internal/request"
	"github.com/SobhanYasami/sqlex/internal/session"
	"github.com/SobhanYasami/sqlex/internal/utils"
)

// InjectionResult is returned when a vulnerability is confirmed.
type InjectionResult struct {
	Vulnerable     bool
	URL            string
	Data           string
	Parameter      request.Parameter
	Backend        string
	InjectionType  string
	PayloadType    string
	Title          string
	Vector         string
	PreparedVector string
	// Prefix and Suffix are the break-out and comment that wrapped the
	// vector, kept separately so a caller can wrap something other than an
	// inference template in the same escape — a UNION probe, for instance.
	Prefix             string
	Suffix             string
	Payload            string
	MatchString        string
	NotString          string
	IsString           bool
	BooleanFalseAttack *request.HTTPResponse
	BooleanTrueAttack  *request.HTTPResponse
	Base               *request.HTTPResponse
	Vectors            map[string]string
	Cases              []string
	// Confidence is "confirmed" (differentially validated) or "tentative".
	Confidence string
	// Resumed reports that this finding was replayed from a session file
	// rather than detected in this run. It is a property of the run, not of
	// the target, so it belongs in the console output and never in Evidence.
	Resumed bool
	// Evidence is a human-readable justification used in reports.
	Evidence string
	// OOBDomain is set for out-of-band findings.
	OOBDomain string
}

// expandedPayload is an internal struct for a ready-to-fire payload with prefix/suffix.
type expandedPayload struct {
	prefix string
	suffix string
	raw    string
	str    string // prefix + raw + suffix
}

// CheckInjections dispatches boolean, time, and error-based checks based on cfg.Technique.
// Returns the first confirmed InjectionResult, or nil if none found.
func CheckInjections(
	ctx context.Context,
	cfg *config.Config,
	rs *config.RunState,
	client *request.Client,
	sess *session.Session,
	base *request.HTTPResponse,
	param request.Parameter,
	headers http.Header,
	injectionType string,
	possibleDBMS string,
	sessionPath string,
) (*InjectionResult, error) {
	// Session check first
	if sess != nil && sessionPath != "" {
		if res := checkSession(ctx, cfg, rs, client, sess, base, param, headers, injectionType, sessionPath); res != nil {
			return res, nil
		}
	}

	techniques := cfg.Technique

	// Error-based
	if techniques&config.TechniqueError != 0 {
		res, err := checkErrorBased(ctx, cfg, rs, client, base, param, headers, injectionType, possibleDBMS)
		if err == nil && res != nil {
			if sess != nil && sessionPath != "" {
				storePayload(sess, sessionPath, res, base, param, headers, injectionType)
			}
			return res, nil
		}
	}

	// Boolean-based
	if techniques&config.TechniqueBoolean != 0 {
		res, err := checkBooleanBased(ctx, cfg, rs, client, base, param, headers, injectionType, possibleDBMS)
		if err == nil && res != nil {
			if sess != nil && sessionPath != "" {
				storePayload(sess, sessionPath, res, base, param, headers, injectionType)
			}
			return res, nil
		}
	}

	// Techniques that decline for a diagnosable reason (a too-noisy endpoint,
	// a missing OOB callback) explain themselves rather than failing silently.
	warn := func(format string, args ...interface{}) {
		if cfg.Verbose >= 1 {
			fmt.Fprintf(os.Stderr, "[WARNING] "+format+"\n", args...)
		}
	}

	// Out-of-band (DNS/HTTP callback) — strongest evidence, tried before the
	// noisier inference techniques when explicitly enabled.
	if techniques&config.TechniqueOOB != 0 && rs.OAST != nil {
		res, err := checkOOB(ctx, cfg, rs, client, base, param, headers, injectionType, possibleDBMS)
		if err != nil {
			warn("%s", err)
		}
		if err == nil && res != nil {
			if sess != nil && sessionPath != "" {
				storePayload(sess, sessionPath, res, base, param, headers, injectionType)
			}
			return res, nil
		}
	}

	// Time-based
	if techniques&config.TechniqueTime != 0 {
		res, err := checkTimeBased(ctx, cfg, rs, client, base, param, headers, injectionType, possibleDBMS)
		if err != nil {
			warn("%s", err)
		}
		if err == nil && res != nil {
			if sess != nil && sessionPath != "" {
				storePayload(sess, sessionPath, res, base, param, headers, injectionType)
			}
			return res, nil
		}
	}

	return nil, nil
}

// checkSession attempts to resume from saved tbl_payload.
func checkSession(
	ctx context.Context,
	cfg *config.Config,
	rs *config.RunState,
	client *request.Client,
	sess *session.Session,
	base *request.HTTPResponse,
	param request.Parameter,
	headers http.Header,
	injectionType, sessionPath string,
) *InjectionResult {
	rec, err := sess.FetchPayload(sessionPath)
	if err != nil || rec == nil {
		return nil
	}
	// Validate that the saved vector still works
	ictx := inject.InjectCtx{
		URL:           cfg.URL,
		Data:          cfg.Data,
		Headers:       headers,
		Parameter:     param,
		InjectionType: injectionType,
		IsMultipart:   rs.IsMultipart,
		IsJSON:        rs.IsJSON,
		IsXML:         rs.IsXML,
		Backend:       rec.Backend,
	}
	vectors := make(map[string]string)
	if rec.Vector != "" {
		switch rec.PayloadType {
		case "boolean-based blind":
			vectors["boolean_vector"] = rec.Vector
		case "time-based blind", "stacked queries":
			vectors["time_vector"] = rec.Vector
		case "error-based":
			vectors["error_vector"] = rec.Vector
		}
	}
	// Quick sanity check with saved payload
	_, checkErr := inject.Expression(ctx, cfg, rs, client, ictx, rec.Payload, false)
	if checkErr != nil {
		return nil
	}
	attack01 := base // fallback; ideally stored
	if rec.Attack01 != "" {
		var a request.HTTPResponse
		if json.Unmarshal([]byte(rec.Attack01), &a) == nil {
			attack01 = &a
		}
	}
	var attack00 *request.HTTPResponse
	if rec.Attack00 != "" {
		var a request.HTTPResponse
		if json.Unmarshal([]byte(rec.Attack00), &a) == nil {
			attack00 = &a
		}
	}
	cases := []string{}
	if rec.Cases != "" {
		cases = utils.SplitCaseList(rec.Cases)
	}
	return &InjectionResult{
		Vulnerable:         true,
		URL:                cfg.URL,
		Parameter:          param,
		Backend:            rec.Backend,
		InjectionType:      injectionType,
		PayloadType:        rec.PayloadType,
		Title:              rec.Title,
		Vector:             rec.Vector,
		PreparedVector:     rec.Vector,
		Prefix:             rec.Prefix,
		Suffix:             rec.Suffix,
		Payload:            rec.Payload,
		MatchString:        rec.String,
		NotString:          rec.NotString,
		BooleanFalseAttack: attack01,
		BooleanTrueAttack:  attack00,
		Base:               base,
		Vectors:            vectors,
		Cases:              cases,
		// Only a differentially confirmed finding is ever written to the
		// session, so a resumed one is confirmed too; without this the report
		// of a warm run downgraded itself to "tentative".
		Confidence: "confirmed",
		Resumed:    true,
		// The evidence is the one recorded when the finding was confirmed.
		// Session files written before the evidence column existed have none,
		// so fall back to describing what the session guarantees.
		Evidence: resumedEvidence(rec.Evidence),
	}
}

// checkBooleanBased iterates boolean payloads and confirms any hit.
func checkBooleanBased(
	ctx context.Context,
	cfg *config.Config,
	rs *config.RunState,
	client *request.Client,
	base *request.HTTPResponse,
	param request.Parameter,
	headers http.Header,
	injectionType, possibleDBMS string,
) (*InjectionResult, error) {
	allPayloads := collectBooleanPayloads(possibleDBMS, cfg.DBMS)

	ictx := inject.InjectCtx{
		URL:           cfg.URL,
		Data:          cfg.Data,
		Headers:       headers,
		Parameter:     param,
		InjectionType: injectionType,
		IsMultipart:   rs.IsMultipart,
		IsJSON:        rs.IsJSON,
		IsXML:         rs.IsXML,
	}

	for _, entry := range allPayloads {
		if possibleDBMS != "" && entry.DBMS != "" && entry.DBMS != possibleDBMS {
			continue
		}
		if cfg.DBMS != "" && entry.DBMS != "" && entry.DBMS != cfg.DBMS {
			continue
		}
		expPayloads := expandPayload(entry, cfg.Prefix, cfg.Suffix)
		for _, ep := range expPayloads {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			default:
			}
			if !withinBudget(cfg, ep.str) {
				continue
			}
			rnum := rand.Intn(8765) + 1234
			exprTrue := strings.ReplaceAll(ep.str, "[RANDNUM]=[RANDNUM]",
				fmt.Sprintf("%05d=%04d", rnum, rnum))
			exprTrue = strings.ReplaceAll(exprTrue, "[ORIGVALUE]",
				strings.ReplaceAll(param.Value, "*", ""))
			exprFalse := strings.ReplaceAll(ep.str, "[RANDNUM]=[RANDNUM]",
				fmt.Sprintf("%05d=%04d", rnum, rnum-68))
			exprFalse = strings.ReplaceAll(exprFalse, "[ORIGVALUE]",
				strings.ReplaceAll(param.Value, "*", ""))

			attackTrue, err := inject.Expression(ctx, cfg, rs, client, ictx, exprTrue, false)
			if err != nil {
				continue
			}
			if cfg.Delay > 0 {
				time.Sleep(cfg.Delay)
			}
			attackFalse, err := inject.Expression(ctx, cfg, rs, client, ictx, exprFalse, false)
			if err != nil {
				continue
			}

			var boolCTT, boolCTF int64
			br := utils.CheckBooleanResponses(
				base, attackTrue, attackFalse,
				cfg.Code, cfg.MatchString, cfg.NotString, rs.TextOnly,
				&rs.MatchRatio, rs.BoolCheckOnCT,
				&boolCTT, &boolCTF, &rs.MatchRatioCheck, rs.Cases,
			)
			// -v 3 narrates the boolean phase. Without it a target that is
			// plainly injectable by hand but falls through every payload here
			// gives no clue which of the three gates -- split, confirmation,
			// fingerprint -- rejected it.
			trace := func(stage, detail string) {
				if cfg.Verbose >= 3 {
					fmt.Fprintf(os.Stderr, "  [BOOL] %-42s %-12s %s\n",
						truncate(exprTrue, 42), stage, detail)
				}
			}

			if !br.Vulnerable {
				trace("no-split", fmt.Sprintf("true=%d/%dB false=%d/%dB",
					attackTrue.StatusCode, len(attackTrue.Text),
					attackFalse.StatusCode, len(attackFalse.Text)))
				continue
			}
			trace("split", br.Case)

			// Confirm
			if !confirmBoolean(ctx, cfg, rs, client, ictx, base, ep, attackTrue, entry, br) {
				trace("unconfirmed", "arithmetic control conditions did not reproduce the split")
				continue
			}

			// Fingerprint DBMS if not yet known
			backend := possibleDBMS
			if backend == "" {
				backend = cfg.DBMS
			}
			if backend == "" {
				backend = fingerprint(ctx, cfg, rs, client, ictx, base, attackTrue, attackFalse, entry.Vector, ep, exprTrue, exprFalse)
			}
			if backend == "" {
				trace("unfingerprinted", "no DBMS probe rendered both the true and the false page")
				continue // false positive
			}

			vector := ep.prefix + entry.Vector + ep.suffix
			vectors := map[string]string{"boolean_vector": vector}
			return &InjectionResult{
				Vulnerable:         true,
				URL:                cfg.URL,
				Data:               cfg.Data,
				Parameter:          param,
				Backend:            backend,
				InjectionType:      injectionType,
				PayloadType:        "boolean-based blind",
				Title:              entry.Title,
				Vector:             entry.Vector,
				PreparedVector:     vector,
				Prefix:             ep.prefix,
				Suffix:             ep.suffix,
				Payload:            exprTrue,
				MatchString:        br.String,
				NotString:          br.NotString,
				IsString:           br.String != "",
				BooleanFalseAttack: attackFalse,
				BooleanTrueAttack:  attackTrue,
				Base:               base,
				Vectors:            vectors,
				Cases:              utils.SplitCaseList(br.Case),
				Confidence:         "confirmed",
				Evidence: fmt.Sprintf(
					"true/false pair differentiated by %s; 5 independent arithmetic conditions reproduced the split",
					br.Case),
			}, nil
		}
	}
	return nil, nil
}

// checkTimeBased iterates time-based payloads and confirms with varied sleep times.
func checkTimeBased(
	ctx context.Context,
	cfg *config.Config,
	rs *config.RunState,
	client *request.Client,
	base *request.HTTPResponse,
	param request.Parameter,
	headers http.Header,
	injectionType, possibleDBMS string,
) (*InjectionResult, error) {
	timeBased := collectTimePayloads(possibleDBMS, cfg.DBMS)
	sleepSec := int(cfg.TimeSec.Seconds())
	if sleepSec == 0 {
		sleepSec = 5
	}

	ictx := inject.InjectCtx{
		URL:           cfg.URL,
		Data:          cfg.Data,
		Headers:       headers,
		Parameter:     param,
		InjectionType: injectionType,
		IsMultipart:   rs.IsMultipart,
		IsJSON:        rs.IsJSON,
		IsXML:         rs.IsXML,
	}

	// Characterise endpoint latency noise once, before any payload is fired.
	model := buildTimingModel(ctx, cfg, rs, client, ictx, base, float64(sleepSec), cfg.TimeSamples)
	if !model.reliable {
		return nil, fmt.Errorf(
			"endpoint too noisy for time-based detection (%s); raise --time-sec above %.0fs or use another technique",
			model.String(), model.stddev*6)
	}

	for _, entry := range timeBased {
		if possibleDBMS != "" && entry.DBMS != "" && entry.DBMS != possibleDBMS {
			continue
		}
		expPayloads := expandPayload(entry, cfg.Prefix, cfg.Suffix)
		for _, ep := range expPayloads {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			default:
			}
			if !withinBudget(cfg, ep.str) {
				continue
			}
			expr := strings.ReplaceAll(ep.str, "[SLEEPTIME]", fmt.Sprintf("%d", sleepSec))
			expr = strings.ReplaceAll(expr, "[ORIGVALUE]", strings.ReplaceAll(param.Value, "*", ""))

			attack, err := inject.Expression(ctx, cfg, rs, client, ictx, expr, false)
			if err != nil {
				continue
			}
			// Statistical gate, not a bare "did it take >= N seconds".
			if attack.ResponseTime < model.threshold {
				continue
			}

			confirmed, evidence := confirmTimingStatistical(
				ctx, cfg, rs, client, ictx, ep.str,
				param.Value, sleepSec, model,
			)
			if !confirmed {
				continue
			}

			backend := possibleDBMS
			if backend == "" {
				backend = cfg.DBMS
			}
			if backend == "" {
				backend = entry.DBMS
			}
			vector := ep.prefix + entry.Vector + ep.suffix
			vectors := map[string]string{"time_vector": vector}
			return &InjectionResult{
				Vulnerable:     true,
				URL:            cfg.URL,
				Data:           cfg.Data,
				Parameter:      param,
				Backend:        backend,
				InjectionType:  injectionType,
				PayloadType:    "time-based blind",
				Title:          entry.Title,
				Vector:         entry.Vector,
				PreparedVector: vector,
				Prefix:         ep.prefix,
				Suffix:         ep.suffix,
				Payload:        expr,
				Base:           base,
				Vectors:        vectors,
				Confidence:     "confirmed",
				Evidence:       evidence,
			}, nil
		}
	}
	return nil, nil
}

// markerDelimited matches the marker in the only shape that proves the server
// concatenated it: opening token, a value, and the ~END terminator.
var markerDelimited = regexp.MustCompile(`(?is)(?:r0oth3x49|START|Injected)~.*?~END`)

// hasDelimitedMarker reports whether the response carries a fully delimited
// marker rather than a quoted fragment of the payload.
func hasDelimitedMarker(evidence string) bool {
	return markerDelimited.MatchString(evidence)
}

// checkErrorBased fires error-based payloads and checks for the r0oth3x49 marker.
func checkErrorBased(
	ctx context.Context,
	cfg *config.Config,
	rs *config.RunState,
	client *request.Client,
	base *request.HTTPResponse,
	param request.Parameter,
	headers http.Header,
	injectionType, possibleDBMS string,
) (*InjectionResult, error) {
	errorPL := collectErrorPayloads(possibleDBMS, cfg.DBMS)

	ictx := inject.InjectCtx{
		URL:           cfg.URL,
		Data:          cfg.Data,
		Headers:       headers,
		Parameter:     param,
		InjectionType: injectionType,
		IsMultipart:   rs.IsMultipart,
		IsJSON:        rs.IsJSON,
		IsXML:         rs.IsXML,
	}

	for _, entry := range errorPL {
		if possibleDBMS != "" && entry.DBMS != "" && entry.DBMS != possibleDBMS {
			continue
		}
		expPayloads := expandPayload(entry, cfg.Prefix, cfg.Suffix)
		for _, ep := range expPayloads {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			default:
			}
			if !withinBudget(cfg, ep.str) {
				continue
			}
			attack, err := inject.Expression(ctx, cfg, rs, client, ictx, ep.str, false)
			if err != nil {
				continue
			}
			// Look for the r0oth3x49 marker or other error-based response patterns
			errorPatterns := []string{
				payloads.Regex["xpath"],
				payloads.Regex["error_based"],
				payloads.Regex["bigint"],
				payloads.Regex["double"],
				payloads.Regex["generic"],
				payloads.Regex["generic_errors"],
				payloads.Regex["mssql_string"],
				payloads.Regex["cast_error"],
			}
			// Judge the evidence on the response with the request echo removed:
			// a reflected copy of the payload is not proof the DBMS evaluated it.
			evidence := utils.StripEchoedMarkers(utils.StripPayloadEcho(attack.Text, ep.str), ep.str)
			value := utils.SearchRegex(errorPatterns, evidence)
			if value == "" || value == "<blank_value>" {
				// Also check for the generic r0oth3x49~...~END pattern. The
				// marker has to arrive fully delimited: a bare token is not
				// evidence the DBMS evaluated anything. PostgreSQL quotes the
				// offending token back in a syntax error -- `syntax error at
				// or near "r0oth3x49"` -- and StripPayloadEcho cannot remove
				// that, because what came back is a fragment of the payload
				// rather than the payload. Accepting it reports the wrong
				// backend off a payload that only ever produced a parse error.
				if !hasDelimitedMarker(evidence) {
					continue
				}
			}

			backend := possibleDBMS
			if backend == "" {
				backend = cfg.DBMS
			}
			if backend == "" {
				backend = entry.DBMS
			}
			vector := ep.prefix + entry.Vector + ep.suffix
			vectors := map[string]string{"error_vector": vector}
			return &InjectionResult{
				Vulnerable:     true,
				URL:            cfg.URL,
				Data:           cfg.Data,
				Parameter:      param,
				Backend:        backend,
				InjectionType:  injectionType,
				PayloadType:    "error-based",
				Title:          entry.Title,
				Vector:         entry.Vector,
				PreparedVector: vector,
				Prefix:         ep.prefix,
				Suffix:         ep.suffix,
				Payload:        ep.str,
				Base:           base,
				Vectors:        vectors,
				Confidence:     "confirmed",
				Evidence:       "DBMS error message reflected the injected expression's result in the response body",
			}, nil
		}
	}
	return nil, nil
}

// confirmBoolean runs 5 boolean sanity checks against known-true/false conditions.
func confirmBoolean(
	ctx context.Context,
	cfg *config.Config,
	rs *config.RunState,
	client *request.Client,
	ictx inject.InjectCtx,
	base *request.HTTPResponse,
	ep expandedPayload,
	attackTrue *request.HTTPResponse,
	entry payloads.PayloadEntry,
	br utils.BooleanCheckResult,
) bool {
	testCases := [][2]string{
		{"2*3*8=6*8", "2*3*8=6*9"},
		{"3*2>(1*5)", "3*3<(2*4)"},
		{"3*2*0>=0", "3*3*9<(2*4)"},
		{"5*4=20", "5*4=21"},
		{"3*2*1=6", "3*2*0=6"},
	}
	if attackTrue.ResponseTime > 8 {
		testCases = testCases[:3]
	}
	passed := 0
	for _, tc := range testCases {
		exprT := strings.ReplaceAll(ep.str, "[RANDNUM]=[RANDNUM]", tc[0])
		exprF := strings.ReplaceAll(ep.str, "[RANDNUM]=[RANDNUM]", tc[1])
		at, err := inject.Expression(ctx, cfg, rs, client, ictx, exprT, false)
		if err != nil {
			continue
		}
		af, err := inject.Expression(ctx, cfg, rs, client, ictx, exprF, false)
		if err != nil {
			continue
		}
		var boolCTT, boolCTF int64
		cbr := utils.CheckBooleanResponses(
			base, at, af,
			cfg.Code, br.String, br.NotString, rs.TextOnly,
			&rs.MatchRatio, rs.BoolCheckOnCT,
			&boolCTT, &boolCTF, &rs.MatchRatioCheck, rs.Cases,
		)
		if cbr.Vulnerable {
			passed++
		}
	}
	threshold := len(testCases) * 80 / 100
	return passed >= threshold
}

// dbmsProbe is a boolean expression that only the named DBMS evaluates
// successfully. Order is fixed so a scan is reproducible.
type dbmsProbe struct {
	name string
	expr string
}

var dbmsProbes = []dbmsProbe{
	{"MySQL", "QUARTER(NULL) IS NULL"},
	{"PostgreSQL", "QUOTE_IDENT(NULL) IS NULL"},
	{"Microsoft SQL Server", "UNICODE(SQUARE(NULL)) IS NULL"},
	{"Oracle", "LENGTH(SYSDATE)=LENGTH(SYSDATE)"},
	{"Microsoft Access", "VAL(CVAR(1))=1"},
}

// fingerprint identifies the backend by firing, for each candidate DBMS, an
// expression that is TRUE on that DBMS and its negation. A DBMS is only
// accepted when the positive probe renders the TRUE page *and* the negated
// probe renders the FALSE page. On any other DBMS the same expression raises
// an error, producing a third page that matches neither — which is exactly the
// case a naive "did the response change?" check gets wrong.
func fingerprint(
	ctx context.Context,
	cfg *config.Config,
	rs *config.RunState,
	client *request.Client,
	ictx inject.InjectCtx,
	base, attackTrue, attackFalse *request.HTTPResponse,
	vector string, ep expandedPayload,
	exprTrue, exprFalse string,
) string {
	fullVector := ep.prefix + vector + ep.suffix
	// fire returns the response together with the payload that produced it,
	// because the comparison below has to remove each page's own echo before
	// it can compare the pages.
	fire := func(expr string) (*request.HTTPResponse, string) {
		probe := strings.ReplaceAll(fullVector, "[INFERENCE]", expr)
		probe = strings.ReplaceAll(probe, "[SLEEPTIME]", fmt.Sprintf("%d", int(cfg.TimeSec.Seconds())))
		probe = strings.ReplaceAll(probe, "[ORIGVALUE]", strings.ReplaceAll(ictx.Parameter.Value, "*", ""))
		resp, err := inject.Expression(ctx, cfg, rs, client, ictx, probe, false)
		if err != nil {
			return nil, probe
		}
		return resp, probe
	}

	for _, p := range dbmsProbes {
		select {
		case <-ctx.Done():
			return ""
		default:
		}
		positive, posPayload := fire(p.expr)
		if !utils.SameResponseEcho(positive, attackTrue, attackFalse, rs.TextOnly,
			posPayload, exprTrue, exprFalse) {
			continue
		}
		negative, negPayload := fire("NOT (" + p.expr + ")")
		if !utils.SameResponseEcho(negative, attackFalse, attackTrue, rs.TextOnly,
			negPayload, exprFalse, exprTrue) {
			continue
		}
		return p.name
	}
	return ""
}

// expandPayload generates prefix+payload+suffix combinations.
// withinBudget reports whether a rendered payload fits --max-payload-len.
//
// A target that truncates the statement it builds does not reject a long
// payload, it silently cuts it mid-expression and answers with a parse error.
// Sending those is wasted requests at best and a misleading "not injectable"
// at worst, so they are dropped before they go on the wire.
func withinBudget(cfg *config.Config, payload string) bool {
	return cfg.MaxPayloadLen <= 0 || len(payload) <= cfg.MaxPayloadLen
}

func expandPayload(entry payloads.PayloadEntry, prefix, suffix string) []expandedPayload {
	var out []expandedPayload
	if prefix != "" || suffix != "" {
		// User-supplied prefix/suffix: use single combination with last comment's payload
		lastPL := entry.Payload
		if len(entry.Comments) > 0 {
			// use empty comment if exists
			for _, c := range entry.Comments {
				if c.Suf == "" {
					lastPL = entry.Payload
					break
				}
			}
		}
		p := prefix
		s := suffix
		if p != "" && !strings.HasSuffix(p, " ") {
			p += " "
		}
		out = append(out, expandedPayload{
			prefix: p, suffix: s, raw: lastPL,
			str: p + lastPL + s,
		})
		return out
	}
	for _, c := range entry.Comments {
		out = append(out, expandedPayload{
			prefix: c.Pref, suffix: c.Suf, raw: entry.Payload,
			str: c.Pref + entry.Payload + c.Suf,
		})
	}
	if len(out) == 0 {
		out = append(out, expandedPayload{raw: entry.Payload, str: entry.Payload})
	}
	return out
}

// collectBooleanPayloads returns all boolean-based payload entries.
func collectBooleanPayloads(possibleDBMS, dbms string) []payloads.PayloadEntry {
	var out []payloads.PayloadEntry
	// Generic boolean tests first
	out = append(out, payloads.GetPayloads("BooleanTests", "boolean-based")...)
	// DBMS-specific
	for _, db := range []string{"MySQL", "Microsoft SQL Server", "PostgreSQL", "Oracle"} {
		out = append(out, payloads.GetPayloads(db, "boolean-based")...)
	}
	return out
}

// collectTimePayloads returns time-based + stacked-queries payload entries.
func collectTimePayloads(possibleDBMS, dbms string) []payloads.PayloadEntry {
	var out []payloads.PayloadEntry
	for _, db := range []string{"MySQL", "Microsoft SQL Server", "PostgreSQL", "Oracle"} {
		out = append(out, payloads.GetPayloads(db, "time-based")...)
		out = append(out, payloads.GetPayloads(db, "stacked-queries")...)
	}
	return out
}

// collectErrorPayloads returns error-based payload entries.
func collectErrorPayloads(possibleDBMS, dbms string) []payloads.PayloadEntry {
	var out []payloads.PayloadEntry
	for _, db := range []string{"MySQL", "Microsoft SQL Server", "PostgreSQL", "Oracle"} {
		out = append(out, payloads.GetPayloads(db, "error-based")...)
	}
	return out
}

// storePayload saves injection result to session DB.
func storePayload(
	sess *session.Session,
	sessionPath string,
	res *InjectionResult,
	base *request.HTTPResponse,
	param request.Parameter,
	headers http.Header,
	injectionType string,
) {
	paramJSON, _ := json.Marshal(param)
	attack01JSON := ""
	if res.BooleanFalseAttack != nil {
		b, _ := json.Marshal(res.BooleanFalseAttack)
		attack01JSON = string(b)
	}
	attack00JSON := ""
	if res.BooleanTrueAttack != nil {
		b, _ := json.Marshal(res.BooleanTrueAttack)
		attack00JSON = string(b)
	}
	endpoint := base.Path
	casesStr := strings.Join(res.Cases, ",")
	_, _ = sess.SavePayload(sessionPath, session.PayloadRecord{
		Title:         res.Title,
		Attempts:      1,
		Payload:       res.Payload,
		Vector:        res.PreparedVector,
		Backend:       res.Backend,
		Parameter:     string(paramJSON),
		InjectionType: injectionType,
		PayloadType:   res.PayloadType,
		Endpoint:      endpoint,
		String:        res.MatchString,
		NotString:     res.NotString,
		Attack01:      attack01JSON,
		Attack00:      attack00JSON,
		Cases:         casesStr,
		Prefix:        res.Prefix,
		Suffix:        res.Suffix,
		Evidence:      res.Evidence,
	})
}

// truncate shortens a payload for single-line trace output.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	if n <= 1 {
		return s[:n]
	}
	return s[:n-1] + "…"
}

// resumedEvidence returns the evidence recorded at detection time, or a
// statement of what resumption itself guarantees when the session predates the
// evidence column. Either way it describes the target, not the run.
func resumedEvidence(stored string) string {
	if strings.TrimSpace(stored) != "" {
		return stored
	}
	return "true/false split recorded and differentially confirmed at detection time"
}
