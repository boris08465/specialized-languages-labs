#!/bin/bash
set -eu

# Проверка работает при запуске из любого каталога.
cd "$(dirname "$0")/.."

export GOENV=off
export GOTOOLCHAIN=local
export GOWORK=off
export GOFLAGS=
export GOOS=linux
export GOARCH=amd64
export GOAMD64=v1
export CGO_ENABLED=0
export GOPROXY=off
export GOTELEMETRY=off
unset GOROOT GOEXPERIMENT

expected=$(cat toolchain.txt)
actual=$(go version)
if [ "$actual" != "$expected" ]; then
    printf 'Toolchain mismatch: expected [%s], got [%s]\n' "$expected" "$actual" >&2
    exit 1
fi

# Новый кеш заставляет повторить компиляцию при каждом запуске.
lab_cache=$(mktemp -d)
trap 'rm -rf -- "$lab_cache"' 0
export GOCACHE="$lab_cache"

unformatted=$(gofmt -l cmd)
if [ -n "$unformatted" ]; then
    printf 'Run gofmt for:\n%s\n' "$unformatted" >&2
    exit 1
fi

go vet ./...
go test -count=1 ./...
mkdir -p bin
go build -trimpath -buildvcs=false -o bin/standcheck ./cmd/standcheck

expected_output=$(printf 'standcheck: ready (linux/amd64)\ntoolchain: %s' "$(go env GOVERSION)")
actual_output=$(./bin/standcheck)
if [ "$actual_output" != "$expected_output" ]; then
    printf 'Unexpected program output:\n%s\n' "$actual_output" >&2
    exit 1
fi
printf '%s\n' "$actual_output"
printf 'CHECK OK\n'
