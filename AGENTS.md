# AGENTS.md: efmesh-sim (the synthetic festival behind the EF settings)

For people and AI agents. Contributing rules for every EF Mesh repo: `CONTRIBUTING.md` in the `efmesh/.github`
repo. Overview of all repos: `docs/HANDOVER.md` in efmesh-deploy.

## What this repo is

A synthetic Electric Forest: 1,200 simulated radio carriers walking between FAKE stages, camps and gateways,
per-node firmware behaviour, LoRa airtime, a managed-flood hop model, abuse and CGNAT studies. It runs the
real `efmesh_ingest` code in-process. `REPORT.md` holds the results and the recommendations they led to
(the 19-bit public precision, the 30-minute secondary position timer, the broker's per-IP limits).
Nothing here touches a network, a broker or a radio.

## How it fits

Evidence for efmesh-firmware's position settings (`efmesh/userPrefs.ef27.jsonc`), efmesh-setup's precision cap
and efmesh-broker's limits (`deploy/nftables-efmesh.nft`). Needs `efmesh-ingest` checked out next to it with
its `.venv` (`sim.sh` uses it, waits for a 1-min load under 12 and runs under `nice`).

## Commands

```sh
./sim.sh -m pytest -q simtests        # verified 2026-12-30: 19 passed
./sim.sh -m pytest -q bugs            # ingest bug cases, expected to FAIL on the efmesh-ingest commit named in README
./sim.sh run_sim.py --fw efcell --bits 19 --sec-own --sec-keepalive 1800 --smart-min-s 300 --smart-min-m 200 --name x
./runs.sh                             # every scenario in REPORT.md (about 1 h on an idle machine)
./sim.sh run_cgnat.py                 # CGNAT / Starlink study
python3 plots.py                      # charts/*.png (needs matplotlib)
```

Only the `simtests` suite was rerun for this file. Seeds are fixed: a rerun gives the same numbers.

## Rules that must not break

- Everything is synthetic and labelled FAKE (`efsim/geo.py`, `efsim/schedule.py`): no real attendee data, no
  real positions, no captured traffic, ever.
- Call the real ingest code; don't fork a copy of it here.
- A change to a model or a default needs the REPORT.md section it affects updated, with the run that shows it.
- `bugs/` cases are failing tests on purpose; move one to the ingest's own tests when it is fixed there.

## Where to start reading

1. `README.md`, then `REPORT.md` (section 8: the EF27 decision; section 5: why camps got their own port).
2. `efsim/sim.py` (main loop), `efsim/firmware.py`, `efsim/radio.py`, `efsim/crowd.py`.
3. `efsim/analysis.py`, `efsim/abuse.py`, `efsim/cgnat.py`, `simtests/`.
