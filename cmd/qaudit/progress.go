package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/gofastercloud/qaudit/pkg/model"
)

type progressReporter struct {
	enabled  bool
	w        io.Writer
	mu       sync.Mutex
	lastDraw time.Time
	lastLine string
	drawn    bool
}

func shouldEnableProgress(w io.Writer, quiet bool) bool {
	if quiet || w == nil {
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

func newProgressReporter(w io.Writer, quiet bool) *progressReporter {
	return &progressReporter{
		enabled: shouldEnableProgress(w, quiet),
		w:       w,
	}
}

func (p *progressReporter) Handle(ev model.ProgressEvent) {
	if !p.enabled {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	now := time.Now()
	isComplete := ev.TotalTargets > 0 && ev.CompletedTargets >= ev.TotalTargets && ev.Phase == model.PhaseProbe
	if !isComplete && !p.lastDraw.IsZero() && now.Sub(p.lastDraw) < 80*time.Millisecond {
		return
	}

	line := formatProgressLine(ev)
	if line == p.lastLine {
		return
	}
	p.lastDraw = now
	p.lastLine = line
	p.drawn = true
	_, _ = fmt.Fprintf(p.w, "\r\x1b[2K%s", line)
}

func (p *progressReporter) Finish() {
	if !p.enabled {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.drawn {
		_, _ = fmt.Fprint(p.w, "\r\x1b[2K")
		p.drawn = false
	}
}

func formatProgressLine(ev model.ProgressEvent) string {
	const barWidth = 20
	pct := 0
	if ev.TotalTargets > 0 {
		pct = (ev.CompletedTargets * 100) / ev.TotalTargets
		if pct > 100 {
			pct = 100
		}
	}
	filled := (pct * barWidth) / 100
	bar := strings.Repeat("=", filled) + strings.Repeat("-", barWidth-filled)

	line := fmt.Sprintf("[%s] %3d%% %s %d/%d",
		bar, pct, ev.Phase, ev.CompletedTargets, ev.TotalTargets)
	if ev.CoalescedHits > 0 {
		line += fmt.Sprintf(" (coalesced:%d)", ev.CoalescedHits)
	}
	if ev.CurrentTarget != "" {
		line += " " + ev.CurrentTarget
	}
	line += fmt.Sprintf(" %s", ev.Elapsed.Round(10*time.Millisecond))
	return line
}
