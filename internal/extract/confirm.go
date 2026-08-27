package extract

import (
	"context"
	"fmt"
	"strings"

	"github.com/fatih/color"

	"github.com/SobhanYasami/sqlex/internal/config"
	"github.com/SobhanYasami/sqlex/internal/inject"
	"github.com/SobhanYasami/sqlex/internal/payloads"
	"github.com/SobhanYasami/sqlex/internal/request"
)

// charResearchAttempts is how many times a character whose equality probe
// disagrees with the search result is searched for again before the value is
// reported as unverified.
const charResearchAttempts = 2

// needsCharConfirmation reports whether extracted characters have to be
// re-checked with a direct equality probe.
//
// A boolean or error channel answers the same question the same way every
// time. A time channel answers it with a stopwatch: one request that queues
// behind another sleeping query, or one burst of latency, reads as "true" when
// the answer was false. A binary search cannot recover from that -- a single
// wrong comparison silently moves the result by up to half the remaining range
// and every later comparison honours the mistake.
//
// Observed on LAB-27: CURRENT_SCHEMA() came back as `publtc`, one character off
// (`i`, 0x69, read as `t`, 0x74), with no indication anything had gone wrong.
func needsCharConfirmation(ectx ExtractionCtx) bool {
	return ectx.VectorType == "time_vector"
}

// confirmCharAt asks the target directly whether the character at pos is ch,
// using the equality probe rather than the comparison the search ran on.
func confirmCharAt(
	ctx context.Context,
	cfg *config.Config,
	rs *config.RunState,
	client *request.Client,
	ectx ExtractionCtx,
	dataPL, queryable string,
	pos int,
	ch rune,
) (bool, error) {
	probe := payloads.RenderProbe(dataPL, queryable, pos, int(ch))
	expr := strings.ReplaceAll(
		strings.ReplaceAll(ectx.Vector, "[INFERENCE]", probe),
		"[SLEEPTIME]", fmt.Sprintf("%d", int(cfg.TimeSec.Seconds())),
	)
	resp, err := inject.Expression(ctx, cfg, rs, client, injectCtx(ectx), expr, false)
	if err != nil {
		return false, err
	}
	return evalHit(ectx, rs, resp, cfg), nil
}

// warnUnverifiedChar reports a character that never agreed with its own
// equality probe. The value is still returned -- a best guess named as one is
// more useful than a silent substitution -- but the run says so.
func warnUnverifiedChar(pos int, ch rune) {
	color.New(color.FgYellow).Fprintf(color.Output,
		"[WARNING] character %d ('%c') could not be confirmed after %d searches; the value may be wrong\n",
		pos, ch, charResearchAttempts+1)
}
