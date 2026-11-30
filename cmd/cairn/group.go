package main

import (
	"context"
	"errors"
	"fmt"
	"sync"
)

// runAll is errgroup's behaviour in ~15 lines of standard library (the module would be a new
// dependency): the first error cancels the others, and it waits for all before returning.
func runAll(ctx context.Context, fns ...func(context.Context) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		wg    sync.WaitGroup
		once  sync.Once
		first error
	)
	for _, f := range fns {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := f(ctx); err != nil {
				once.Do(func() { first = err; cancel() })
			}
		}()
	}
	wg.Wait()
	return first
}

// A stop by signal is a clean exit (0), so systemd's Restart=on-failure restarts only on errors.
func runOutcome(err error) outcome {
	if err == nil || errors.Is(err, context.Canceled) {
		return outcome{}
	}
	return outcome{stderr: fmt.Sprintf("cairn run: %v\n", err), code: 1}
}
