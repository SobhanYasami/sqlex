package detection

import (
	"context"
	"fmt"
	"math"
	"strings"

	"github.com/SobhanYasami/sqlex/internal/config"
	"github.com/SobhanYasami/sqlex/internal/inject"
	"github.com/SobhanYasami/sqlex/internal/request"
)

// timingModel describes the natural response-time noise of an endpoint.
// Time-based detection is the single largest source of false positives in
// SQLi tooling — a slow endpoint, a cold cache or a jittery upstream all look
// like a successful SLEEP(). Modelling the noise first and requiring the
// payload to clear a statistical threshold (rather than a fixed number of
// seconds) is what turns a "maybe" into a report that survives triage.
type timingModel struct {
	samples []float64
	mean    float64
	stddev  float64
	max     float64
	// threshold is the response time a genuine sleep must exceed.
	threshold float64
	// reliable is false when the endpoint is too noisy for the chosen sleep.
	reliable bool
}

// buildTimingModel fires n clean (non-injected) requests to characterise noise.
func buildTimingModel(
	ctx context.Context,
	cfg *config.Config,
	rs *config.RunState,
	client *request.Client,
	ictx inject.InjectCtx,
	base *request.HTTPResponse,
	sleepSec float64,
	n int,
) timingModel {
	m := timingModel{}
	if n < 2 {
		n = 2
	}
	if base != nil && base.ResponseTime > 0 {
		m.samples = append(m.samples, base.ResponseTime)
	}
	for i := 0; i < n; i++ {
		select {
		case <-ctx.Done():
			return finaliseModel(m, sleepSec)
		default:
		}
		resp, err := inject.Expression(ctx, cfg, rs, client, ictx, "", true)
		if err != nil || resp == nil {
			continue
		}
		m.samples = append(m.samples, resp.ResponseTime)
	}
	return finaliseModel(m, sleepSec)
}

func finaliseModel(m timingModel, sleepSec float64) timingModel {
	if len(m.samples) == 0 {
		m.mean, m.stddev, m.max = 0, 0, 0
		m.threshold = sleepSec * 0.75
		m.reliable = sleepSec > 0
		return m
	}
	var sum float64
	for _, v := range m.samples {
		sum += v
		if v > m.max {
			m.max = v
		}
	}
	m.mean = sum / float64(len(m.samples))
	if len(m.samples) > 1 {
		var sq float64
		for _, v := range m.samples {
			sq += (v - m.mean) * (v - m.mean)
		}
		m.stddev = math.Sqrt(sq / float64(len(m.samples)-1))
	}

	// A genuine sleep must be at least 3 sigma above the mean AND at least
	// 75% of the requested sleep above the slowest clean response we saw.
	statistical := m.mean + 3*m.stddev
	absolute := m.max + sleepSec*0.75
	m.threshold = math.Max(statistical, absolute)

	// If natural jitter alone can reach the threshold, the sleep is too short
	// to distinguish signal from noise on this endpoint.
	m.reliable = sleepSec > 0 && (m.mean+3*m.stddev) < (m.max+sleepSec*0.75)+sleepSec
	if m.stddev > sleepSec/2 {
		m.reliable = false
	}
	return m
}

func (m timingModel) String() string {
	return fmt.Sprintf("baseline mean=%.2fs stddev=%.2fs max=%.2fs threshold=%.2fs",
		m.mean, m.stddev, m.max, m.threshold)
}

// timeProbe fires one payload at a given sleep value and returns its duration.
func timeProbe(
	ctx context.Context,
	cfg *config.Config,
	rs *config.RunState,
	client *request.Client,
	ictx inject.InjectCtx,
	template string,
	sleep int,
	origValue string,
) (float64, bool) {
	expr := strings.ReplaceAll(template, "[SLEEPTIME]", fmt.Sprintf("%d", sleep))
	expr = strings.ReplaceAll(expr, "[ORIGVALUE]", strings.ReplaceAll(origValue, "*", ""))
	resp, err := inject.Expression(ctx, cfg, rs, client, ictx, expr, false)
	if err != nil || resp == nil {
		return 0, false
	}
	return resp.ResponseTime, true
}

// confirmTimingStatistical validates a candidate time-based injection with an
// alternating 0/S/0/S differential test plus a dose-response check at 2S.
// All five probes must behave as predicted; anything less is treated as noise.
func confirmTimingStatistical(
	ctx context.Context,
	cfg *config.Config,
	rs *config.RunState,
	client *request.Client,
	ictx inject.InjectCtx,
	template string,
	origValue string,
	sleepSec int,
	m timingModel,
) (bool, string) {
	type step struct {
		sleep    int
		expectHi bool
	}
	plan := []step{{0, false}, {sleepSec, true}, {0, false}, {sleepSec, true}}

	var lowTimes, highTimes []float64
	for _, st := range plan {
		select {
		case <-ctx.Done():
			return false, "cancelled"
		default:
		}
		got, ok := timeProbe(ctx, cfg, rs, client, ictx, template, st.sleep, origValue)
		if !ok {
			return false, "probe request failed"
		}
		if st.expectHi {
			if got < m.threshold {
				return false, fmt.Sprintf("sleep(%d) responded in %.2fs, below threshold %.2fs", st.sleep, got, m.threshold)
			}
			highTimes = append(highTimes, got)
		} else {
			if got >= m.threshold {
				return false, fmt.Sprintf("sleep(0) responded in %.2fs, at or above threshold %.2fs (endpoint is noisy)", got, m.threshold)
			}
			lowTimes = append(lowTimes, got)
		}
	}

	// Dose-response: doubling the sleep must roughly double the added delay.
	doubled, ok := timeProbe(ctx, cfg, rs, client, ictx, template, sleepSec*2, origValue)
	if !ok {
		return false, "dose-response probe failed"
	}
	expectedMin := avg(highTimes) + float64(sleepSec)*0.6
	if doubled < expectedMin {
		return false, fmt.Sprintf("sleep(%d) responded in %.2fs, expected >= %.2fs — delay does not scale with the payload",
			sleepSec*2, doubled, expectedMin)
	}

	evidence := fmt.Sprintf(
		"%s; sleep(0) avg %.2fs, sleep(%d) avg %.2fs, sleep(%d) %.2fs — delay scales with the injected value",
		m.String(), avg(lowTimes), sleepSec, avg(highTimes), sleepSec*2, doubled)
	return true, evidence
}

func avg(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	var s float64
	for _, x := range v {
		s += x
	}
	return s / float64(len(v))
}
