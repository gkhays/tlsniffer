#!/bin/bash

# Build script for tlsniffer

set -e

echo "Building tlsniffer..."

# Set build variables
VERSION=${VERSION:-"dev"}
BUILD_TIME=$(date -u '+%Y-%m-%d_%H:%M:%S')
GIT_COMMIT=${GIT_COMMIT:-"unknown"}

# Build flags
LDFLAGS="-X main.Version=${VERSION} -X main.BuildTime=${BUILD_TIME} -X main.GitCommit=${GIT_COMMIT}"

# Build the application
go build -ldflags "${LDFLAGS}" -o bin/tlsniffer ./cmd/tlsniffer

echo "Build complete: bin/tlsniffer"
