package report

import (
	"fmt"
	"io"
	"sync"
	"time"
)

// Progress draws one spinner line, such as "⠋ probing 3/10 host", on a
// terminal's stderr and erases it when done.
type Progress struct {
	w     io.Writer
	label string
	mu    sync.Mutex
	done  int
	total int
	last  string
	stop  chan struct{}
	wg    sync.WaitGroup
}

var spin = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

// NewProgress starts the spinner.
func NewProgress(w io.Writer, label string, total int) *Progress {
	p := &Progress{w: w, label: label, total: total, stop: make(chan struct{})}
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		t := time.NewTicker(100 * time.Millisecond)
		defer t.Stop()
		for i := 0; ; i++ {
			select {
			case <-p.stop:
				fmt.Fprint(p.w, "\r\x1b[2K")
				return
			case <-t.C:
				p.mu.Lock()
				fmt.Fprintf(p.w, "\r\x1b[2K\x1b[36m%s\x1b[0m %s %d/%d \x1b[2m%s\x1b[0m", spin[i%len(spin)], p.label, p.done, p.total, clipRunes(p.last, 50))
				p.mu.Unlock()
			}
		}
	}()
	return p
}

// Step records one finished item.
func (p *Progress) Step(name string) {
	p.mu.Lock()
	p.done++
	p.last = name
	p.mu.Unlock()
}

// Done erases the line.
func (p *Progress) Done() {
	close(p.stop)
	p.wg.Wait()
}
