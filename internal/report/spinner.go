package report

import (
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

var spinnerFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

// IsInteractive reports whether w is an interactive terminal suitable for ANSI styling
// and live progress indicators. Returns false for pipes, files, buffers, NO_COLOR, or TERM=dumb.
func IsInteractive(w io.Writer) bool {
	if _, ok := os.LookupEnv("NO_COLOR"); ok {
		return false
	}
	if os.Getenv("TERM") == "dumb" {
		return false
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

// Spinner renders a single-line Braille progress indicator on an interactive terminal
// and erases itself cleanly on Stop. It is a no-op when w is non-interactive.
type Spinner struct {
	w       io.Writer
	stopCh  chan struct{}
	doneCh  chan struct{}
	once    sync.Once
	running bool
}

// StartSpinner starts a live spinner on w if w is an interactive terminal.
// label is called on each frame to produce the current status text.
func StartSpinner(w io.Writer, label func() string) *Spinner {
	s := &Spinner{w: w}
	if !IsInteractive(w) || label == nil {
		return s
	}
	s.stopCh = make(chan struct{})
	s.doneCh = make(chan struct{})
	s.running = true

	go func() {
		defer close(s.doneCh)
		ticker := time.NewTicker(80 * time.Millisecond)
		defer ticker.Stop()

		frame := 0
		render := func() {
			glyph := ansiCyan + spinnerFrames[frame%len(spinnerFrames)] + ansiReset
			msg := ansiDim + label() + ansiReset
			fmt.Fprintf(w, "\r\x1b[2K%s %s", glyph, msg)
			frame++
		}

		render()
		for {
			select {
			case <-s.stopCh:
				fmt.Fprint(w, "\r\x1b[2K")
				return
			case <-ticker.C:
				render()
			}
		}
	}()

	return s
}

// Stop halts the spinner and clears its terminal line. Safe to call multiple times.
func (s *Spinner) Stop() {
	if s == nil || !s.running {
		return
	}
	s.once.Do(func() {
		close(s.stopCh)
		<-s.doneCh
	})
}
