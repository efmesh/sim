#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Re-run the EF x stock Meshtastic compatibility matrix (efmesh-firmware efmesh/COMPATIBILITY.md).
#   compat/run.sh [--versions 2.7.26,2.8.4]
# Simulated radios only: EF nodes are macOS native meshtasticd under a loopback-only sandbox, stock nodes are
# official meshtasticd images, each alone on an internal Docker network. No RF, no LAN, no internet.
# Takes the shared sim lock (/private/tmp/efmesh-sim.lock, also used by efmesh-stack `make chain`): waits
# while it is held, never breaks it. Waits for 1-min load < 12 (sim.sh) and runs under nice.
# Needs: efmesh-firmware ef27 native build (EF_MESHTASTICD or .pio/build/native-macos/meshtasticd),
# efmesh-app checkout (sim/ef/loopback.sb, node.yaml), efmesh-ingest .venv, Docker (Colima) with the images
# listed in compat/matrix.py VERSIONS (about 50-180 MB each; `docker pull` them first).
set -eu
HERE=$(cd "$(dirname "$0")/.." && pwd)
LOCK=/private/tmp/efmesh-sim.lock
waited=0
until mkdir "$LOCK" 2>/dev/null; do
  [ $((waited % 300)) -eq 0 ] && echo "sim lock held by: $(cat "$LOCK/owner" 2>/dev/null), waiting" >&2
  [ $waited -ge 7200 ] && { echo "ABORT: sim lock held for 2 h" >&2; exit 3; }
  sleep 30; waited=$((waited + 30))
done
echo "compat-matrix $(date +%H:%M) pid $$" >"$LOCK/owner"
trap 'rm -rf "$LOCK"' EXIT INT TERM
mkdir -p "$HERE/out/compat"
rcfile="$HERE/out/compat/.rc"
{ rc=0; "$HERE/sim.sh" compat/matrix.py "$@" 2>&1 || rc=$?; echo $rc >"$rcfile"; } | tee "$HERE/out/compat/run.log"
exit "$(cat "$rcfile")"   # 0 = no FAIL, 1 = some FAIL
