<p align="center"><img src="assets/banner.svg" alt="EXPOSURE" width="100%"></p>

<p align="center"><img src="assets/logo.svg" width="120" alt="EXPOSURE logo"></p>

| Patch priority | Findings | Machines |
|---|---|---|
| <img src="assets/screenshot-patches.svg" width="320"> | <img src="assets/screenshot-findings.svg" width="320"> | <img src="assets/screenshot-machines.svg" width="320"> |

# EXPOSURE

## Offline container

Extract the archive and run these commands from the directory containing
Dockerfile. Use a Linux Docker engine with its local builder and a trusted
`python:3.12-slim` image already present for the machine architecture.
If missing, first import a pre-staged image with
`docker load -i python-3.12-slim.tar`. The source archive excludes the base.
Check the image before building. A missing base can trigger registry resolution
even with build networking disabled. No package installation is needed.

```sh
docker image inspect python:3.12-slim
docker build --network=none --pull=false --no-cache -t exposure:local .
docker run --pull=never --rm --network=none exposure:local python -m unittest -v
docker run --pull=never --rm --network=none exposure:local python demo.py
```

Expect seven passing tests. The demo starts the service on a temporary
loopback port, checks both machines, findings and ordered patches over HTTP,
prints the responses and exits. Its last line should read
`PASS: edge-01 Cloudberry 1.10, then worker-02 Inkstone 2.2`.

To keep the API running inside an isolated container, run the first command
below and use the second in another terminal. Only container loopback can
reach the service. Stop with Ctrl+C in the first terminal.

```sh
docker run --pull=never --rm --network=none --name exposure-demo exposure:local
docker exec exposure-demo python -c "from demo import fetch; fetch(('127.0.0.1',8080),'/patches')"
```

## Local Python and inventory

Run `python demo.py` for the same sample checks on the host.

Use Python 3.12 with its standard library. No install, credentials or internet access required.
From this directory run `python -m unittest -v`, then `python exposure.py`.
Open http://127.0.0.1:8080/machines for both machines or
http://127.0.0.1:8080/machines/edge-01 for Cloudberry 1.9 alone.
Stopped Inkstone is omitted. Unknown IDs return HTTP 404. Stop with Ctrl+C.

Use `python exposure.py --inventory machines.json` to specify a UTF-8 snapshot.
The service reads once at startup. Restart to reload. It reports supplied running
flags and does no live discovery. Follow the exact fields in the fictional sample.
Machine IDs are unique ASCII letters, digits, underscores or hyphens with periods
allowed after the first character. Software entries require a nonblank product,
a numeric version string with optional dotted components and a boolean running flag.
Invalid snapshots prevent startup.

## Advisory findings

GET http://127.0.0.1:8080/findings returns one row per matching running entry
and advisory. The sample flags edge-01 Cloudberry 1.9 (DEMO-01, high, fixed
in 1.10) and worker-02 Inkstone 2.1 (DEMO-02, medium, fixed in 2.2).
All data is fictional. Supply another local array with `--advisories advisories.json`.
Use the sample fields, unique nonblank IDs and severity critical, high, medium
or low. Product names match exactly, including case. The introduced version
is included and the fixed version excluded. Compare components numerically,
ignoring trailing zeros (1.9 < 1.10 = 1.10.0). Empty or reversed ranges fail startup.

## Today's patch queue

GET http://127.0.0.1:8080/patches lists recommendations in priority order.
The sample puts edge-01 Cloudberry first (high, upgrade to 1.10), then
worker-02 Inkstone (medium, upgrade to 2.2). No patches are installed.

Each machine and product appears once with distinct affected installed versions
and advisory IDs. The reason names the advisories setting the highest severity.
Priority runs from critical through high and medium to low, with ties sorted
by machine ID then product name, ascending and case-sensitive. The fixed field
is the highest numeric fix among current findings, even when a lower severity
requires it. Review the target against any other applicable ranges before
deployment. No findings yields an empty array.
