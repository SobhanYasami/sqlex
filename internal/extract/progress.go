package extract

import (
	"fmt"
	"os"
	"sync"

	"github.com/fatih/color"

	"github.com/SobhanYasami/sqlex/internal/config"
)

// showsProgress reports whether a run should narrate extraction while it runs.
//
// A boolean or error channel resolves a value in seconds, so silence costs the
// operator nothing. A time channel spends a sleep per comparison: a three-row
// dump is half an hour of requests, and with no output at all a working run and
// a hung one look exactly the same.
func showsProgress(cfg *config.Config, ectx ExtractionCtx) bool {
	return cfg.Verbose >= 2 || ectx.VectorType == "time_vector"
}

// reportProgress redraws the value retrieved so far in place, so a slow run
// shows what it has rather than nothing. The line is finished with a newline
// once the value is complete.
func reportProgress(cfg *config.Config, ectx ExtractionCtx, label, partial string, length int) {
	if !showsProgress(cfg, ectx) {
		return
	}
	if label == "" {
		label = "retrieved"
	}
	got := len([]rune(partial))
	if !isTerminal() {
		// Redrawing in place turns a log file into one very long line, so a
		// redirected run gets the finished value only.
		if got >= length {
			fmt.Fprintf(color.Output, "[INFO] %s: %s (%d/%d)\n", label, partial, got, length)
		}
		return
	}
	fmt.Fprintf(color.Output, "\r[INFO] %s: %s (%d/%d)", label, partial, got, length)
	if got >= length {
		fmt.Fprintln(color.Output)
	}
}

// isTerminal reports whether stdout is a tty, i.e. whether a carriage return
// redraws a line rather than appending to a file. Resolved once: this is asked
// per extracted character.
func isTerminal() bool {
	terminalOnce.Do(func() {
		fi, err := os.Stdout.Stat()
		terminal = err == nil && fi.Mode()&os.ModeCharDevice != 0
	})
	return terminal
}

var (
	terminalOnce sync.Once
	terminal     bool
)
