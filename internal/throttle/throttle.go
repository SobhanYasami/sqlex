// Package throttle keeps a scan under the radar and, more importantly, keeps
// the operator's IP alive: it paces requests with jitter, backs off
// exponentially when the target starts returning block/rate-limit codes, and
// trips a circuit breaker instead of hammering a WAF that has already made up
// its mind.
package throttle

import (
	"context"
	"fmt"
	"math/rand"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// Options configures a Throttle.
type Options struct {
	// Base delay applied to every request (cfg.Delay).
	Delay time.Duration
	// Jitter adds a uniform random [0, Jitter) on top of Delay.
	Jitter time.Duration
	// MaxBackoff caps the exponential backoff sleep.
	MaxBackoff time.Duration
	// BlockThreshold is the number of consecutive block responses that trips
	// the breaker. 0 disables the breaker.
	BlockThreshold int
	// RandomIP adds spoofed client-IP headers to every request.
	RandomIP bool
	// Silent suppresses operator warnings.
	Silent bool
	// Notify receives human-readable throttle events (may be nil).
	Notify func(string)
}

// Throttle is safe for concurrent use.
type Throttle struct {
	opts Options

	mu             sync.Mutex
	consecBlocks   int
	backoff        time.Duration
	trippedReason  string
	blockedTotal   atomic.Int64
	rateLimited    atomic.Int64
	requestsTotal  atomic.Int64
	lastRetryAfter time.Duration
}

// New builds a Throttle with sane defaults for missing fields.
func New(opts Options) *Throttle {
	if opts.MaxBackoff == 0 {
		opts.MaxBackoff = 30 * time.Second
	}
	if opts.BlockThreshold == 0 {
		opts.BlockThreshold = 12
	}
	return &Throttle{opts: opts}
}

// StealthOptions is the preset used by --stealth: slow, jittered, IP-rotating.
func StealthOptions(base time.Duration) Options {
	if base < 500*time.Millisecond {
		base = 500 * time.Millisecond
	}
	return Options{
		Delay:          base,
		Jitter:         1500 * time.Millisecond,
		MaxBackoff:     60 * time.Second,
		BlockThreshold: 8,
		RandomIP:       true,
	}
}

// Wait blocks for the configured pacing plus any pending backoff.
// It returns an error if the breaker has tripped or ctx is cancelled.
func (t *Throttle) Wait(ctx context.Context) error {
	if t == nil {
		return nil
	}
	if reason := t.Tripped(); reason != "" {
		return fmt.Errorf("throttle breaker open: %s", reason)
	}
	t.requestsTotal.Add(1)

	t.mu.Lock()
	sleep := t.opts.Delay + t.backoff
	if t.lastRetryAfter > 0 {
		if t.lastRetryAfter > sleep {
			sleep = t.lastRetryAfter
		}
		t.lastRetryAfter = 0
	}
	t.mu.Unlock()

	if t.opts.Jitter > 0 {
		sleep += time.Duration(rand.Int63n(int64(t.opts.Jitter)))
	}
	if sleep <= 0 {
		return nil
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(sleep):
		return nil
	}
}

// Observe feeds a response back into the throttle so it can adapt.
// blockedBody signals that the body matched a WAF block page.
func (t *Throttle) Observe(status int, hdr http.Header, blockedBody bool) {
	if t == nil {
		return
	}
	blocked := blockedBody || status == 403 || status == 406 || status == 419 ||
		status == 429 || status == 503 || status == 509

	t.mu.Lock()
	defer t.mu.Unlock()

	if !blocked {
		t.consecBlocks = 0
		// decay backoff on success so a single blip doesn't slow the whole run
		if t.backoff > 0 {
			t.backoff /= 2
			if t.backoff < 100*time.Millisecond {
				t.backoff = 0
			}
		}
		return
	}

	t.blockedTotal.Add(1)
	if status == 429 {
		t.rateLimited.Add(1)
	}
	t.consecBlocks++

	if ra := parseRetryAfter(hdr.Get("Retry-After")); ra > 0 {
		t.lastRetryAfter = ra
		t.notify(fmt.Sprintf("target asked for Retry-After %s — honouring it", ra))
	}

	if t.backoff == 0 {
		t.backoff = 500 * time.Millisecond
	} else {
		t.backoff *= 2
	}
	if t.backoff > t.opts.MaxBackoff {
		t.backoff = t.opts.MaxBackoff
	}

	if t.consecBlocks == 3 {
		t.notify(fmt.Sprintf("3 consecutive blocked responses (HTTP %d) — backing off to %s; consider --tamper or --stealth",
			status, t.backoff))
	}
	if t.opts.BlockThreshold > 0 && t.consecBlocks >= t.opts.BlockThreshold {
		t.trippedReason = fmt.Sprintf("%d consecutive blocked responses (last HTTP %d)", t.consecBlocks, status)
	}
}

// Tripped returns a non-empty reason when the breaker is open.
func (t *Throttle) Tripped() string {
	if t == nil {
		return ""
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.trippedReason
}

// Reset closes the breaker again (used after switching tamper chain).
func (t *Throttle) Reset() {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.trippedReason = ""
	t.consecBlocks = 0
	t.backoff = 0
	t.mu.Unlock()
}

// Stats reports counters for the run summary.
func (t *Throttle) Stats() (requests, blocked, rateLimited int64) {
	if t == nil {
		return 0, 0, 0
	}
	return t.requestsTotal.Load(), t.blockedTotal.Load(), t.rateLimited.Load()
}

// SpoofHeaders returns randomised client-IP headers. Many WAFs and app-level
// rate limiters key on these before falling back to the socket address.
func (t *Throttle) SpoofHeaders() http.Header {
	if t == nil || !t.opts.RandomIP {
		return nil
	}
	ip := randomIP()
	h := make(http.Header)
	h.Set("X-Forwarded-For", ip)
	h.Set("X-Real-IP", ip)
	h.Set("X-Originating-IP", ip)
	h.Set("X-Remote-IP", ip)
	h.Set("X-Remote-Addr", ip)
	h.Set("X-Client-IP", ip)
	h.Set("True-Client-IP", ip)
	h.Set("CF-Connecting-IP", ip)
	return h
}

func (t *Throttle) notify(msg string) {
	if t.opts.Silent {
		return
	}
	if t.opts.Notify != nil {
		t.opts.Notify(msg)
	}
}

func parseRetryAfter(v string) time.Duration {
	if v == "" {
		return 0
	}
	if secs, err := strconv.Atoi(v); err == nil {
		if secs < 0 {
			return 0
		}
		if secs > 120 {
			secs = 120
		}
		return time.Duration(secs) * time.Second
	}
	if ts, err := http.ParseTime(v); err == nil {
		d := time.Until(ts)
		if d < 0 {
			return 0
		}
		if d > 2*time.Minute {
			d = 2 * time.Minute
		}
		return d
	}
	return 0
}

// randomIP avoids reserved ranges so the value looks plausible upstream.
func randomIP() string {
	for {
		a := rand.Intn(223) + 1
		switch a {
		case 10, 127, 169, 172, 192, 100:
			continue
		}
		return fmt.Sprintf("%d.%d.%d.%d", a, rand.Intn(256), rand.Intn(256), rand.Intn(254)+1)
	}
}
