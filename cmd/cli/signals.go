package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

func runWithSignals(run func(context.Context) error) error {
	signals := make(chan os.Signal, 2)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(signals)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- run(ctx)
	}()

	select {
	case err := <-done:
		return err
	case <-signals:
		fmt.Fprintln(os.Stderr, "Waiting for shutdown...\nPress Ctrl+C to force-exit.")
		cancel()
	}

	for {
		select {
		case err := <-done:
			return err
		case sig := <-signals:
			if sig == os.Interrupt {
				os.Exit(130)
			}
		}
	}
}
