#!/bin/bash
# build-exe.sh [goos] [goarch]: one-file solve-api (VM child inside, NO site inside).
# Default: this machine. Windows: ./build-exe.sh windows amd64 -> dist/solve-api-windows-amd64.exe
# Run it: ./dist/solve-api-...   then name the site and your proxy on each call:
#   curl -G http://127.0.0.1:8088/token --data-urlencode 'fpUrl=https://<kasada-host>/<id>/<id>/fp' \
#     --data-urlencode 'pageUrl=https://<the page>' --data-urlencode 'proxy=user:pass:host:port' -d device=mac
# How to use: ../docs/EXE.md
set -e
cd "$(dirname "$0")"
OS=${1:-$(go env GOOS)}; ARCH=${2:-$(go env GOARCH)}
EXT=; [ "$OS" = windows ] && EXT=.exe
mkdir -p bundle dist
(cd .. && CGO_ENABLED=0 GOOS=$OS GOARCH=$ARCH go build -trimpath -ldflags='-s -w' -o api/bundle/kasada.bin ./cmd/kasada)
CGO_ENABLED=0 GOOS=$OS GOARCH=$ARCH go build -tags bundle -trimpath -ldflags='-s -w' -o dist/solve-api-$OS-$ARCH$EXT .
rm -rf bundle
ls -la dist/solve-api-$OS-$ARCH$EXT
