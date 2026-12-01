#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
build=$(mktemp -d "${TMPDIR:-/tmp}/novaprobe-tests.XXXXXX")
trap 'rm -rf -- "$build"' EXIT HUP INT TERM
swiftc -swift-version 5 -module-cache-path "$build/modules" \
  "$root/Core/Model.swift" "$root/Core/Wire.swift" "$root/Core/DNSPacket.swift" \
  "$root/Tests/main.swift" -o "$build/tests"
"$build/tests" "$root/Tests/vectors.json"
