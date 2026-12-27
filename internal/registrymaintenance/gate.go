// Package registrymaintenance coordinates destructive maintenance with live
// registry mutation requests in this single-process distribution fork.
package registrymaintenance

import (
	"context"
	"errors"
	"sync"
	"time"
)

var gate struct {
	sync.Mutex
	paused bool
	active int
}

// BeginMutation enters the mutation gate, or returns false while maintenance is paused.
func BeginMutation() bool {
	gate.Lock()
	defer gate.Unlock()
	if gate.paused {
		return false
	}
	gate.active++
	return true
}
func EndMutation() { gate.Lock(); gate.active--; gate.Unlock() }

// drainTimeout bounds how long pushes are turned away while Pause waits for
// the ones already running: a client may take forever over an upload.
var drainTimeout = time.Minute

// ErrBusy means a push was still running when Pause gave up waiting for it.
var ErrBusy = errors.New("a push is still running")

// Pause rejects new mutations and waits for mutations already inside the registry to finish.
// Only one caller holds the pause: another waits for its Resume, so that a short
// operation cannot reopen the registry in the middle of a garbage collection.
// If a push runs on for longer than drainTimeout, Pause reopens the registry
// and fails with ErrBusy.
func Pause(ctx context.Context) error {
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for !takePause() {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
	drained := time.NewTimer(drainTimeout)
	defer drained.Stop()
	for {
		gate.Lock()
		active := gate.active
		gate.Unlock()
		if active == 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			Resume()
			return ctx.Err()
		case <-drained.C:
			Resume()
			return ErrBusy
		case <-ticker.C:
		}
	}
}

func takePause() bool {
	gate.Lock()
	defer gate.Unlock()
	if gate.paused {
		return false
	}
	gate.paused = true
	return true
}

func Resume() { gate.Lock(); gate.paused = false; gate.Unlock() }

var removed struct {
	sync.Mutex
	hooks []func()
}

// OnBlobsRemoved registers a hook for after maintenance deleted blobs from storage.
func OnBlobsRemoved(hook func()) {
	removed.Lock()
	defer removed.Unlock()
	removed.hooks = append(removed.hooks, hook)
}

// BlobsRemoved runs the hooks. Call it before Resume, so that no push sees a
// cache entry for a blob that is gone.
func BlobsRemoved() {
	removed.Lock()
	defer removed.Unlock()
	for _, hook := range removed.hooks {
		hook()
	}
}
