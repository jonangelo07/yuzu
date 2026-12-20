#!/usr/bin/env bash
# Builds a tiny offline test image (yuzu-test:latest) from this machine's own
# binaries, so the integration tests run without pulling anything.
set -euo pipefail
ROOT=$(mktemp -d)
trap 'rm -rf "$ROOT"' EXIT
BINS="sh bash ln sleep timeout tar id cat mkdir ls wc grep rm uname echo touch chmod head yes"
mkdir -p "$ROOT"/{bin,usr/bin,etc,tmp,work,proc,sys,dev}
chmod 1777 "$ROOT/tmp"
for b in $BINS; do
  # prefer the real system binary over any local wrapper script
  src=$( [ -x "/usr/bin/$b" ] && echo "/usr/bin/$b" || command -v "$b")
  cp -L "$src" "$ROOT/bin/$b"
  { ldd "$src" 2>/dev/null || true; } | { grep -o '/[^ ]*' || true; } | while read -r lib; do
    mkdir -p "$ROOT$(dirname "$lib")"; cp -L "$lib" "$ROOT$lib"
  done
done
printf 'root:x:0:0::/root:/bin/sh\noperator:x:1000:1000::/work:/bin/sh\n' > "$ROOT/etc/passwd"
printf 'root:x:0:\noperator:x:1000:\n' > "$ROOT/etc/group"
chmod 1777 "$ROOT/work"  # writable by the sandbox user without needing root here
tar -C "$ROOT" --numeric-owner --owner=0 --group=0 -c . | docker import -c 'ENV PATH=/bin:/usr/bin' - yuzu-test:latest >/dev/null
echo "built yuzu-test:latest"
