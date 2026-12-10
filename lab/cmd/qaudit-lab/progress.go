package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/gofastercloud/qaudit/lab"
)

// challengeProgress renders live progress for qaudit-lab --challenge.
// On interactive TTYs (when NO_COLOR and TERM=dumb are unset), it renders an
// ANSI single-line progress bar; otherwise it emits plain phase lines.
type challengeProgress struct {
	tty       bool
	w         io.Writer
	mu        sync.Mutex
	lastDraw  time.Time
	lastLine  string
	lastPhase string
	drawn     bool
}

func shouldEnableProgress(w io.Writer) bool {
	if w == nil {
		return false
	}
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	if strings.EqualFold(os.Getenv("TERM"), "dumb") {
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
	return (fi.Mode() & os.ModeCharDevice) != 0
}

func newChallengeProgress(w io.Writer) *challengeProgress {
	return &challengeProgress{
		tty: shouldEnableProgress(w),
		w:   w,
	}
}

func (p *challengeProgress) Handle(ev lab.ProgressEvent) {
	if p == nil || p.w == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	if !p.tty {
		if ev.Phase != "" && ev.Phase != p.lastPhase {
			p.lastPhase = ev.Phase
			_, _ = fmt.Fprintf(p.w, "[challenge] %s: %s (%dms)\n", ev.Phase, ev.Message, ev.ElapsedMs)
		}
		return
	}

	now := time.Now()
	isComplete := ev.Total > 0 && ev.Completed >= ev.Total
	if !isComplete && !p.lastDraw.IsZero() && now.Sub(p.lastDraw) < 80*time.Millisecond {
		return
	}

	line := formatChallengeProgressLine(ev)
	if line == p.lastLine {
		return
	}
	p.lastDraw = now
	p.lastLine = line
	p.drawn = true
	_, _ = fmt.Fprintf(p.w, "\r\x1b[2K%s", line)
}

func (p *challengeProgress) Finish() {
	if p == nil || !p.tty {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.drawn {
		_, _ = fmt.Fprint(p.w, "\r\x1b[2K")
		p.drawn = false
	}
}

func formatChallengeProgressLine(ev lab.ProgressEvent) string {
	const barWidth = 20
	pct := 0
	if ev.Total > 0 {
		pct = (ev.Completed * 100) / ev.Total
		if pct > 100 {
			pct = 100
		}
	}
	filled := (pct * barWidth) / 100
	bar := strings.Repeat("=", filled) + strings.Repeat("-", barWidth-filled)

	line := fmt.Sprintf("[%s] %3d%% %s %d/%d", bar, pct, ev.Phase, ev.Completed, ev.Total)
	if ev.Message != "" {
		line += " " + ev.Message
	}
	line += fmt.Sprintf(" (%dms)", ev.ElapsedMs)
	return line
}
