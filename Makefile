APP_NAME := cipher_vault
DIST_DIR := dist
MODULE := $(shell go list -m)
VERSION := $(shell git describe --tags --always 2>/dev/null || echo dev)
GIT_COMMIT := $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
BUILD_TIME := $(shell date -u +%Y-%m-%dT%H:%M:%SZ)

.PHONY: all
all:
	mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w -X $(MODULE)/internal/version.Version=$(VERSION) -X $(MODULE)/internal/version.GitCommit=$(GIT_COMMIT) -X $(MODULE)/internal/version.BuildTime=$(BUILD_TIME)" -o $(DIST_DIR)/$(APP_NAME) .
