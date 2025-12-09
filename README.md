# TLS Sniffer

A Go application for TLS traffic analysis and monitoring.

## Project Structure

```
.
├── cmd/
│   └── tlsniffer/       # Application entry point
│       └── main.go
├── internal/            # Private application code
│   ├── config/          # Configuration management
│   └── sniffer/         # Core sniffer logic
├── pkg/                 # Public libraries
│   ├── logger/          # Logging utilities
│   └── utils/           # General utilities
├── test/                # Additional test files
├── docs/                # Documentation
├── build/               # Build scripts and configurations
└── go.mod               # Go module definition
```

## Getting Started

### Prerequisites

- Go 1.21 or higher

### Installation

```bash
go mod download
```

### Build

```bash
go build -o bin/tlsniffer ./cmd/tlsniffer
```

### Run

```bash
go run ./cmd/tlsniffer
```

## Development

### Running Tests

```bash
go test ./...
```

### Linting

```bash
golangci-lint run
```

## License

This project is licensed under the Apache License 2.0 - see the [LICENSE](LICENSE) file for details.

## References

- https://go.dev/blog/tls-cipher-suites
- https://pkg.go.dev/crypto/tls
- https://github.com/golangci/golangci-lint
