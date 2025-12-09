package logger

import (
	"log/slog"
	"os"
)

// Logger provides structured logging functionality using slog
type Logger struct {
	*slog.Logger
}

// New creates a new Logger instance with the specified prefix as a component attribute
func New(prefix string) *Logger {
	handler := slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	})
	logger := slog.New(handler)

	// Add prefix as a component attribute if provided
	if prefix != "" {
		logger = logger.With("component", prefix)
	}

	return &Logger{
		Logger: logger,
	}
}

// Info logs an informational message
func (l *Logger) Info(msg string, args ...any) {
	l.Logger.Info(msg, args...)
}

// Error logs an error message
func (l *Logger) Error(msg string, args ...any) {
	l.Logger.Error(msg, args...)
}

// Debug logs a debug message
func (l *Logger) Debug(msg string, args ...any) {
	l.Logger.Debug(msg, args...)
}

// Warn logs a warning message
func (l *Logger) Warn(msg string, args ...any) {
	l.Logger.Warn(msg, args...)
}
