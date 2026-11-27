#!/usr/bin/env bash
# Fetches the fio / iperf3 static builds the benchmark uses (YABS's own releases) into dist/bench/,
# verified against the SHA-256 values compiled into the agent (src/bench/mod.rs, BINS).
# The vaahapp server serves them at /dl/bench/. Run by build.sh; skips files already verified.
set -euo pipefail
cd "$(dirname "$0")"
REL=https://github.com/masonr/yet-another-bench-script/releases/download
mkdir -p dist/bench
# tag file sha256 (same values as BINS in src/bench/mod.rs)
while read -r tag file sum; do
  out="dist/bench/$file"
  if [ -f "$out" ] && echo "$sum  $out" | sha256sum -c --quiet - 2>/dev/null; then continue; fi
  curl -fsSL --retry 3 --connect-timeout 15 -o "$out.tmp" "$REL/$tag/$file"
  echo "$sum  $out.tmp" | sha256sum -c --quiet - || { rm -f "$out.tmp"; echo "checksum mismatch: $file" >&2; exit 1; }
  mv -f "$out.tmp" "$out"
done <<'EOF'
fio-3.43 fio_x64 cb7c6570da16df37328d9acdd613d5ff48317cf6b5122bfafe97b4d85038d5a9
fio-3.43 fio_aarch64 3054eb476d0b70e8e0b3ee0109d1d2ad057b5443411510d825775a4b79d518e4
iperf3-3.22.1 iperf3_x64 5ccd40e2275dd1d9e4645caa7d803b23f1bf677ac4a1a95125c9003557f0429a
iperf3-3.22.1 iperf3_aarch64 8fc3b8840367a2816d0d0a7f812fbe6a8b6f33f5b8a3d392e1176194f42ea52f
EOF
# The values above must match the binary's list.
for s in $(awk '/^(fio|iperf3)-/ {print $3}' "$0"); do
  grep -q "$s" src/bench/mod.rs || { echo "hash $s not in src/bench/mod.rs" >&2; exit 1; }
done
ls -l dist/bench
