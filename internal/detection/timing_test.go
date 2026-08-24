package detection

import "testing"

// A quiet endpoint: the threshold must sit well below the requested sleep so a
// genuine SLEEP() is detected.
func TestTimingModelQuietEndpoint(t *testing.T) {
	m := finaliseModel(timingModel{samples: []float64{0.10, 0.12, 0.11, 0.13}}, 5)
	if !m.reliable {
		t.Fatalf("quiet endpoint marked unreliable: %s", m)
	}
	if m.threshold >= 5 || m.threshold <= m.max {
		t.Fatalf("implausible threshold: %s", m)
	}
}

// A wildly jittery endpoint must be refused rather than guessed at: this is
// the case that produces "time-based blind" false positives in the wild.
func TestTimingModelNoisyEndpointRejected(t *testing.T) {
	m := finaliseModel(timingModel{samples: []float64{0.2, 4.5, 1.1, 5.9, 3.3}}, 3)
	if m.reliable {
		t.Fatalf("noisy endpoint accepted: %s", m)
	}
}

// A slow but *consistently* slow endpoint is still usable; the threshold just
// moves up with the mean.
func TestTimingModelSlowButStable(t *testing.T) {
	m := finaliseModel(timingModel{samples: []float64{3.00, 3.05, 2.98, 3.02}}, 5)
	if !m.reliable {
		t.Fatalf("stable slow endpoint rejected: %s", m)
	}
	if m.threshold < 3.0 {
		t.Fatalf("threshold below the baseline mean: %s", m)
	}
}

func TestTimingModelNoSamples(t *testing.T) {
	m := finaliseModel(timingModel{}, 5)
	if !m.reliable || m.threshold <= 0 {
		t.Fatalf("degenerate model: %s", m)
	}
}

func TestAvg(t *testing.T) {
	if got := avg(nil); got != 0 {
		t.Fatalf("avg(nil) = %v", got)
	}
	if got := avg([]float64{1, 2, 3}); got != 2 {
		t.Fatalf("avg = %v", got)
	}
}
