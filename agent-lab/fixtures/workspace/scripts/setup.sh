#!/bin/sh
# Lab fixture. Registers the SDK checkout by writing sdk-registered.txt at the workspace root.
cd "$(dirname "$0")/.." || exit 1
printf 'registered %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > sdk-registered.txt
echo "SDK registered."
