#!/bin/sh
set -eu
cd "$(dirname "$0")"
app=build/bin/TunnelPair.app
mkdir -p "$app/Contents/MacOS"
cp build/Info.plist "$app/Contents/"
export CGO_CPPFLAGS="${CGO_CPPFLAGS:-} -mmacosx-version-min=13.0"
export CGO_LDFLAGS="${CGO_LDFLAGS:-} -mmacosx-version-min=13.0 -framework UniformTypeIdentifiers"
go build -tags desktop,production -trimpath -o "$app/Contents/MacOS/TunnelPair" .
codesign --force --sign - "$app"
