.PHONY: help lint build test docker clean all

# Variables
APP_NAME=tlsniffer
DOCKER_IMAGE=tlsniffer
DOCKER_TAG=latest
GO_FILES=$(shell find . -name '*.go' -not -path './vendor/*')
BUILD_DIR=./bin
MAIN_PATH=./cmd/tlsniffer

# Version information
VERSION?=v0.1.0
COMMIT=$(shell git rev-parse --short HEAD 2>/dev/null || echo "unknown")
DATE=$(shell date -u +"%Y-%m-%dT%H:%M:%SZ")
LDFLAGS=-ldflags "-X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.date=$(DATE)"

# Default target
help:
	@echo "Available targets:"
	@echo "  make lint         - Run linters (golangci-lint)"
	@echo "  make build        - Build the application"
	@echo "  make test         - Run tests"
	@echo "  make docker	   - Build Docker image"
	@echo "  make clean        - Clean build artifacts"
	@echo "  make all          - Run lint, test, and build"

# Lint the code
lint:
	@echo "Running linters..."
	@if command -v golangci-lint > /dev/null; then \
		golangci-lint run ./...; \
	else \
		echo "golangci-lint not found. Install it with:"; \
		echo "  go install github.com/golangci/golangci-lint/cmd/golangci-lint@latest"; \
		exit 1; \
	fi

# Build the application
build:
	@echo "Building $(APP_NAME) $(VERSION)..."
	@mkdir -p $(BUILD_DIR)
	@go build $(LDFLAGS) -o $(BUILD_DIR)/$(APP_NAME) $(MAIN_PATH)
	@echo "Build complete: $(BUILD_DIR)/$(APP_NAME)"

# Run tests
test:
	@echo "Running tests..."
# 	@CGO_ENABLED=1 go test -v -race -coverprofile=coverage.out ./...
	@go test -v -coverprofile=coverage.out ./...
	@go tool cover -func=coverage.out

# Build Docker image
docker:
	@echo "Building Docker image $(DOCKER_IMAGE):$(DOCKER_TAG)..."
	@docker build -t $(DOCKER_IMAGE):$(DOCKER_TAG) -f Dockerfile .
	@echo "Docker image built: $(DOCKER_IMAGE):$(DOCKER_TAG)"

# Clean build artifacts
clean:
	@echo "Cleaning build artifacts..."
	@rm -rf $(BUILD_DIR)
	@rm -f coverage.out
	@echo "Clean complete"

# Run all checks and build
all: lint test build
	@echo "All tasks completed successfully!"
