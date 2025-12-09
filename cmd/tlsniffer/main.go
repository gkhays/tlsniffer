package main

import (
	"log/slog"
	"os"
)

var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

func main() {
	if err := run(); err != nil {
		slog.Error("fatal error", "error", err)
		os.Exit(1)
	}
}

func run() error {
	slog.Info("TLS Sniffer - Starting...",
		"version", version,
		"commit", commit,
		"date", date)

	// Application logic goes here

	return nil
}
