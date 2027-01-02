#!/usr/bin/env bash
# Packs the release binary with the files it needs, then checks that the packed copy starts.
# Usage: package.sh <target triple> <platform name>. The archive ends up in dist/.
set -euo pipefail

target=$1
platform=$2
version=$(sed -n 's/^version = "\(.*\)".*/\1/p' Cargo.toml | head -n 1)
name="rusty-llmproxy-v$version-$platform"
build_dir="${CARGO_TARGET_DIR:-target}/$target/release"

work=$(mktemp -d)
server=""
cleanup() {
  if [ -n "$server" ]; then
    kill "$server" 2>/dev/null || true
    wait "$server" 2>/dev/null || true # Windows cannot delete a program that still runs
  fi
  rm -rf "$work"
}
trap cleanup EXIT

mkdir -p dist "$work/$name" "$work/check"
cp README.md CHANGELOG.md LICENSE pricing.toml .env.example "$work/$name/"
cp -r docs "$work/$name/"
cp docs/download.md "$work/$name/START-HERE.md"

case "$platform" in
  windows-*)
    exe=rusty-llmproxy.exe
    archive="$name.zip"
    cp "$build_dir/$exe" "$work/$name/"
    # Windows' own tar writes zip files too. Compress-Archive would store paths with
    # backslashes, which other unzip tools can get wrong.
    (cd "$work" && "$(cygpath -u "$SYSTEMROOT")/System32/tar.exe" -a -cf "$archive" "$name" \
      && powershell -NoProfile -Command \
        "\$ErrorActionPreference = 'Stop'; Expand-Archive -Path '$archive' -DestinationPath check")
    ;;
  *)
    exe=rusty-llmproxy
    archive="$name.tar.gz"
    cp "$build_dir/$exe" "$work/$name/"
    tar -C "$work" -czf "$work/$archive" "$name"
    tar -C "$work/check" -xzf "$work/$archive"
    ;;
esac

# Start the unpacked copy the way a user would, on a port that is unlikely to be taken.
cd "$work/check/$name"
"./$exe" --version | grep -F "$version"
cp .env.example .env
# Another program on the port would answer in place of ours. 7 means nothing is listening.
port_check=0
curl -s --max-time 5 -o /dev/null http://127.0.0.1:18080/healthz || port_check=$?
if [ "$port_check" -ne 7 ]; then
  echo "Port 18080 is already in use" >&2
  exit 1
fi
PROXY_BIND_ADDR=127.0.0.1:18080 "./$exe" > "$work/server.log" 2>&1 &
server=$!
healthy=false
for _ in {1..30}; do
  kill -0 "$server" 2>/dev/null || break # it stopped, so waiting longer is no use
  if curl -fsS --max-time 5 http://127.0.0.1:18080/healthz 2>/dev/null; then
    healthy=true
    break
  fi
  sleep 1
done
if [ "$healthy" = false ]; then
  echo "The packed program did not start:" >&2
  cat "$work/server.log"
  exit 1
fi
echo
cd - > /dev/null

mv -f "$work/$archive" dist/
echo "Packed dist/$archive"
