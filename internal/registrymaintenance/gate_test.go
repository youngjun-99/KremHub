package registrymaintenance

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestPauseWaitsForActiveAndRejectsNewMutations(t *testing.T) {
	if !BeginMutation() {
		t.Fatal("initial mutation rejected")
	}
	done := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		done <- Pause(ctx)
	}()
	time.Sleep(50 * time.Millisecond)
	if BeginMutation() {
		EndMutation()
		t.Fatal("mutation entered while pause pending")
	}
	EndMutation()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if BeginMutation() {
		EndMutation()
		t.Fatal("mutation entered while paused")
	}
	Resume()
	if !BeginMutation() {
		t.Fatal("mutation rejected after resume")
	}
	EndMutation()
}

// One client that never finishes its upload must not keep everyone from pushing.
func TestPauseGivesUpOnAPushThatNeverEnds(t *testing.T) {
	defer func(d time.Duration) { drainTimeout = d }(drainTimeout)
	drainTimeout = 50 * time.Millisecond
	if !BeginMutation() {
		t.Fatal("initial mutation rejected")
	}
	defer EndMutation()
	if err := Pause(context.Background()); !errors.Is(err, ErrBusy) {
		t.Fatalf("pause = %v", err)
	}
	if !BeginMutation() {
		t.Fatal("pushes are still turned away")
	}
	EndMutation()
}

func TestSecondPauseWaitsForTheFirst(t *testing.T) {
	if err := Pause(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := Pause(ctx); err == nil {
		t.Fatal("two callers hold the pause")
	}
	if BeginMutation() {
		EndMutation()
		t.Fatal("the pause that gave up reopened the registry")
	}
	Resume()
	if err := Pause(context.Background()); err != nil {
		t.Fatal(err)
	}
	Resume()
}
