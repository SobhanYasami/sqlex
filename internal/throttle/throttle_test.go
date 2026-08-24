package throttle

import (
	"context"
	"net/http"
	"testing"
	"time"
)

func TestBackoffGrowsAndDecays(t *testing.T) {
	th := New(Options{Silent: true})
	h := make(http.Header)
	for i := 0; i < 3; i++ {
		th.Observe(403, h, true)
	}
	th.mu.Lock()
	grown := th.backoff
	th.mu.Unlock()
	if grown < 2*time.Second {
		t.Fatalf("backoff did not grow: %s", grown)
	}
	th.Observe(200, h, false)
	th.mu.Lock()
	decayed := th.backoff
	th.mu.Unlock()
	if decayed >= grown {
		t.Fatalf("backoff did not decay: %s -> %s", grown, decayed)
	}
}

func TestBreakerTrips(t *testing.T) {
	th := New(Options{Silent: true, BlockThreshold: 4})
	h := make(http.Header)
	for i := 0; i < 4; i++ {
		th.Observe(429, h, true)
	}
	if th.Tripped() == "" {
		t.Fatal("breaker should be open")
	}
	if err := th.Wait(context.Background()); err == nil {
		t.Fatal("Wait should refuse once the breaker is open")
	}
	th.Reset()
	if th.Tripped() != "" {
		t.Fatal("Reset did not close the breaker")
	}
}

func TestSuccessResetsConsecutiveBlocks(t *testing.T) {
	th := New(Options{Silent: true, BlockThreshold: 3})
	h := make(http.Header)
	th.Observe(403, h, true)
	th.Observe(403, h, true)
	th.Observe(200, h, false)
	th.Observe(403, h, true)
	if th.Tripped() != "" {
		t.Fatal("breaker tripped on non-consecutive blocks")
	}
}

func TestRetryAfterHonoured(t *testing.T) {
	th := New(Options{Silent: true})
	h := make(http.Header)
	h.Set("Retry-After", "7")
	th.Observe(429, h, true)
	th.mu.Lock()
	ra := th.lastRetryAfter
	th.mu.Unlock()
	if ra != 7*time.Second {
		t.Fatalf("Retry-After ignored: %s", ra)
	}
}

func TestRetryAfterClamped(t *testing.T) {
	if got := parseRetryAfter("100000"); got != 120*time.Second {
		t.Fatalf("unclamped Retry-After: %s", got)
	}
	if got := parseRetryAfter("garbage"); got != 0 {
		t.Fatalf("garbage parsed as %s", got)
	}
}

func TestSpoofHeadersDisabledByDefault(t *testing.T) {
	if New(Options{Silent: true}).SpoofHeaders() != nil {
		t.Fatal("spoofing should be opt-in")
	}
	h := New(Options{Silent: true, RandomIP: true}).SpoofHeaders()
	if h.Get("X-Forwarded-For") == "" {
		t.Fatal("expected spoofed client-IP headers")
	}
}

// Every method must tolerate a nil receiver: callers hold a possibly-unset
// throttle on RunState.
func TestNilThrottleIsSafe(t *testing.T) {
	var th *Throttle
	if err := th.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}
	th.Observe(403, make(http.Header), true)
	th.Reset()
	if th.Tripped() != "" || th.SpoofHeaders() != nil {
		t.Fatal("nil throttle misbehaved")
	}
}
