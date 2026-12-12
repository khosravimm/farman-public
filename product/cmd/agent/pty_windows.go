//go:build windows

package main

import (
	"context"
	"fmt"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/UserExistsError/conpty"
	"golang.org/x/sys/windows"
)

// winTerm is an interactive shell on a real Windows pseudo-console (ConPTY,
// Windows 10 1809+). ConPTY gives the viewer a genuine terminal — echo, line
// editing, ANSI/VT colors and curses-style TUIs all work, just like the Unix
// PTY path. The shell inherits the agent's token, so under the SYSTEM service it
// is elevated.
type winTerm struct {
	cpty *conpty.ConPty
	name string
	cancel context.CancelFunc
	waitDone chan struct{}
	closeOnce sync.Once
	closeErr error
	lastOutput atomic.Int64
}

func startShell() (termSession, error) {
	if !conpty.IsConPtyAvailable() {
		return nil, fmt.Errorf("ConPTY not available (needs Windows 10 1809+)")
	}
	// A reasonable initial size; the viewer sends a resize as soon as it connects.
	cpty, err := conpty.Start("powershell.exe -NoLogo -NoProfile", conpty.ConPtyDimensions(120, 30))
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	t := &winTerm{cpty: cpty, name: "powershell", cancel: cancel, waitDone: make(chan struct{})}
	go t.watchProcess(ctx)
	return t, nil
}

// ConPTY may keep its output pipe alive after the initial shell exits.
// Wait for that process explicitly, then give the existing output reader a
// bounded opportunity to drain before closing the pseudoconsole. Do not wait
// for pipe EOF to trigger the only Close call.
func (t *winTerm) watchProcess(ctx context.Context) {
	_, err := t.cpty.Wait(ctx)
	// Close must never race Wait's use of the library's process handle.
	close(t.waitDone)
	if err != nil {
		if ctx.Err() == nil { log.Printf("terminal: ConPTY process wait: %v", err) }
		return
	}
	start := time.Now()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		last := time.Unix(0, t.lastOutput.Load())
		if last.Before(start) { last = start }
		if time.Since(last) >= 250*time.Millisecond || time.Since(start) >= 2*time.Second {
			_ = t.Close()
			return
		}
		select {
		case <-ctx.Done(): return
		case <-tick.C:
		}
	}
}

func (t *winTerm) Read(p []byte) (int, error) {
	n, err := t.cpty.Read(p)
	if n > 0 { t.lastOutput.Store(time.Now().UnixNano()) }
	return n, err
}
func (t *winTerm) Write(p []byte) (int, error) { return t.cpty.Write(p) }
func (t *winTerm) Name() string                { return t.name }

func (t *winTerm) Resize(cols, rows uint16) error {
	if cols == 0 || rows == 0 {
		return nil
	}
	return t.cpty.Resize(int(cols), int(rows))
}

func (t *winTerm) Close() error {
	t.closeOnce.Do(func() {
		t.cancel()
		<-t.waitDone
		t.closeErr = t.cpty.Close()
	})
	return t.closeErr
}

// elevated reports whether the current process token is a member of the
// Administrators group (SYSTEM, which the service runs as, qualifies).
func elevated() bool {
	var sid *windows.SID
	if err := windows.AllocateAndInitializeSid(
		&windows.SECURITY_NT_AUTHORITY, 2,
		windows.SECURITY_BUILTIN_DOMAIN_RID, windows.DOMAIN_ALIAS_RID_ADMINS,
		0, 0, 0, 0, 0, 0, &sid,
	); err != nil {
		return false
	}
	defer windows.FreeSid(sid)
	member, err := windows.Token(0).IsMember(sid)
	return err == nil && member
}
