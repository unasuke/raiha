# raiha quic-interop-runner endpoint

Bundles raiha into the container shape that
[quic-interop-runner](https://github.com/quic-interop/quic-interop-runner)
expects: a Docker image with `run_endpoint.sh` at the root and a
small dispatcher (`interop/bin/raiha-interop`) that reads the
runner-provided environment variables and either binds a UDP server
on port 443 or runs the client's requests.

## Layout

```
interop/
├── Dockerfile            # multi-stage build on ruby:4.0-slim
├── run_endpoint.sh       # /app entrypoint exec'd by the runner
├── bin/
│   └── raiha-interop     # Ruby dispatcher, ROLE / TESTCASE_* aware
├── lib/raiha_interop/
│   ├── runner.rb         # the testcases taken in each role
│   ├── common.rb         # what the client and the server share
│   ├── server.rb / client.rb              # hq-interop
│   └── http3_server.rb / http3_client.rb  # http3
├── quic-interop-runner.no-sim.yml     # raiha against itself, no simulator
├── quic-interop-runner.stand-in.yml   # the runner's, with sim/ for ns-3
├── sim/                               # the stand-in simulator
├── run_interop_runner.sh
├── results.rb                         # the two runs of interop.yml in one result
└── README.md
```

## Build

From the repo root:

```sh
docker build -t localhost/raiha-interop:latest -f interop/Dockerfile .
```

The build context must be the repo root because the Dockerfile copies
`Gemfile`, `lib/`, and `interop/`. The image entrypoint is
`run_endpoint.sh`, so any quic-interop-runner invocation works
out of the box.

## Local smoke test

Working files live under the repo's `tmp/` (gitignored). One-time
fixture setup:

```sh
mkdir -p tmp/raiha-{certs,www,downloads,qlog}
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -keyout tmp/raiha-certs/priv.key \
  -out tmp/raiha-certs/cert.pem \
  -subj "/CN=raiha-server"
echo "interop test payload" > tmp/raiha-www/index.html
docker network create raiha-net
```

Run server (detached, `raiha-server` is reachable from the client
container by name on the bridge network):

```sh
docker run -d --name raiha-server --network raiha-net \
  -e ROLE=server -e TESTCASE_SERVER=handshake -e BIND_PORT=4433 \
  -e SSLKEYLOGFILE=/logs/keylog.txt -e QLOGDIR=/logs/qlog \
  -v $(pwd)/tmp/raiha-certs:/certs:ro \
  -v $(pwd)/tmp/raiha-www:/www:ro \
  -v $(pwd)/tmp/raiha-qlog:/logs \
  localhost/raiha-interop:latest
```

Client:

```sh
docker run --rm --network raiha-net \
  -e ROLE=client -e TESTCASE_CLIENT=handshake \
  -e REQUESTS=https://raiha-server:4433/index.html \
  -e DOWNLOADS=/downloads \
  -v $(pwd)/tmp/raiha-downloads:/downloads \
  localhost/raiha-interop:latest
```

## Running with quic-interop-runner

```sh
git clone --depth 1 https://github.com/quic-interop/quic-interop-runner tmp/quic-interop-runner
cd tmp/quic-interop-runner
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
# Add raiha to implementations_quic.json:
#   "raiha": {
#     "image": "localhost/raiha-interop:latest",
#     "url": "https://github.com/unasuke/raiha",
#     "role": "both"
#   }
```

`-c` selects the client implementation, `-s` the server. `-t`
restricts the testcases to run.

### The sim-less compose

The runner's own `docker-compose.yml` puts the ns-3 simulator between
the client and the server. Where that cannot run (see "With the ns-3
simulator" below), the repo ships a sim-less compose at
`interop/quic-interop-runner.no-sim.yml`, so client and server share a
plain bridge network. `interop/run_interop_runner.sh` copies it into
the runner's clone and runs `run.py` on it with the arguments given:

```sh
PYTHON=$PWD/tmp/quic-interop-runner/.venv/bin/python \
  interop/run_interop_runner.sh -c raiha -s raiha \
  -t handshake,transfer,multiplexing,retry,chacha20,keyupdate,http3,resumption,zerortt,v2 -d
```

The runner never takes the compose down, so a network it made
outlives it, and one on the same addresses (193.167.x.x, which
`trace.py` fixes) stops the next run from making its own, whichever
checkout or compose left it. The script makes the network afresh:
before the run it removes the networks on 193.167.x.x with the
stopped containers on them and those named `sim`, `client` and
`server`, and after the run it removes its own the same way. A
container still running is left alone, and the run does not start.
`RUNNER_DIR` points it at another clone of the runner.

The runner's testcase verification is pcap-driven via pyshark and
needs `tshark` / `editcap` to inspect QUIC packets, Wireshark 4.4 or
later. The sim-less compose pins the containers to
`193.167.{0,100}.100` (the IPs that `quic-interop-runner/trace.py`
hardcodes) and sets `NETWORK_SIMULATOR=none`, under which each
endpoint captures its own trace with tcpdump (`run_endpoint.sh`).

`.github/workflows/interop-runner.yml`, run by hand, runs the ten above. versionnegotiation
is implemented on both sides but left out, as the runner cannot run it
yet: `testcases_quic.py` defines `TestCaseVersionNegotiation` but
leaves it out of `TESTCASES_QUIC`, so `-t` does not take it, and its
check reads `p.scid` off each packet `get_vnp` gives, which is a whole
packet rather than its QUIC layer, so it raises `AttributeError` and
ends the run. Listed and read as `p.quic.scid`, it succeeds between
raiha and itself (checked 2026-10-22, runner at `1d6f655`). Before
adding it back to the job, check the runner upstream for a fix or an
issue on this.

### The stand-in simulator

The sim-less compose carries raiha against itself only. The endpoints of the other implementations set their routes through the simulator, `.2` of each network, and their clients wait for it to listen on port 57832, neither of which that compose has. Where the ns-3 simulator does not run either, as under rootless podman, `interop/quic-interop-runner.stand-in.yml` puts a stand-in in its place: `interop/sim` forwards between the two networks at the simulator's addresses with plain Linux routing, captures both sides under the names the runner reads, and listens on 57832, with no delay, bandwidth or loss. Both are copied from http3-ruby's `test/interop` (unasuke/http3-ruby), the stand-in's tcpdump with `--immediate-mode` added, as raiha's handshake is over before the kernel hands the packets over otherwise. raiha's endpoint takes it as it takes the ns-3 simulator.

`COMPOSE=stand-in` has `interop/run_interop_runner.sh` build the stand-in (`raiha-interop-sim`) and run the runner on that compose; under podman it also keeps a container up on a network of its own through the run, as pasta, which carries the bridge networks, cannot otherwise be stopped and started again under Ubuntu's AppArmor profile. The implementations to run against need to be in the clone's `implementations_quic.json` with the role they take:

```sh
COMPOSE=stand-in PYTHON=$PWD/tmp/quic-interop-runner/.venv/bin/python \
  interop/run_interop_runner.sh -s raiha -c raiha,ngtcp2,quic-go -t handshake,transfer,http3 \
  --log-dir logs-server -j result-server.json
```

The testcases of loss, corruption, delay and bandwidth run as they would with no loss and no delay, so their results say nothing of those conditions.

### Against other implementations in CI

`.github/workflows/interop.yml` runs raiha against ngtcp2, quic-go, quiche, neqo, aioquic, picoquic, lsquic, s2n-quic and quinn on each push to main, every Monday at 03:00 UTC and by hand (`workflow_dispatch`), with the runner's own compose and its ns-3 simulator, on GitHub's hosted runner. A push runs `handshake`, `transfer` and `http3`; the weekly and manual runs run every testcase (`-t onlyTests`), and no measurements. A newer run of the same ref cancels one in progress, so a weekly run cancelled by a push is to be started again by hand.

The runner runs twice: raiha's server against the clients (raiha's own included), then raiha's client against the servers, each of the others in the roles `implementations_quic.json` lists it in. With `-i raiha` the runner would run the same pairs at once, but it fails before it writes its result. `interop/results.rb` picks the others by role, merges the two results into one table, raiha first on each side, with the pairs without raiha left null, and writes the table into the job's summary. A pair that fails does not fail the job, as the results are for showing; a run that writes no result does.

The artifact `quic-interop-runner` holds `result.json` and `logs/`, the logs of both runs, pcaps included, for seven days.

### The published image

On each push to main, `interop.yml` also builds this image and pushes it to GHCR as `ghcr.io/unasuke/raiha-interop`, tagged `latest` and `sha-<short SHA>` of the commit, whatever its interop run comes to, so that other projects can run raiha in quic-interop-runner without building it: in `implementations_quic.json`,

```json
"raiha": {
  "image": "ghcr.io/unasuke/raiha-interop:latest",
  "url": "https://github.com/unasuke/raiha",
  "role": "both"
}
```

A `sha-` tag pins a version; `latest` follows main, broken or not.

## Supported testcases

The image runs raiha (`Raiha::QUIC`) with
hq-interop (HTTP/0.9 over QUIC), and HTTP/3 (`Raiha::HTTP3`) for
http3: `interop/lib/raiha_interop/runner.rb` hands the role to
`Server` or `Client`, or to `HTTP3Server` or `HTTP3Client` for http3.

| testcase | client | server |
|----------|--------|--------|
| `handshake`, `transfer`, `multiplexing` | a stream for each request | the file of each path under `WWW` |
| `retry` | follows the Retry | sends a Retry to each client whose address is not validated |
| `chacha20` | offers `TLS_CHACHA20_POLY1305_SHA256` alone, without GREASE | as for `handshake` |
| `keyupdate` | updates keys after the first hundred packets, as it always does | as for `transfer` |
| `versionnegotiation` | elicits a Version Negotiation packet with an Initial of draft-29, which Wireshark reads the long header of, unlike a version reserved for negotiation | answers a version it does not take with a Version Negotiation packet |
| `http3` | a GET over HTTP/3 for each request, on a stream of its own | the file of each path under `WWW` with 200, over HTTP/3 |
| `resumption` | the first request on a connection that waits for a ticket, the rest on a second that resumes it | gives tickets sealed with a key made at random as it starts |
| `zerortt` | as for `resumption`, with the rest in 0-RTT, asked again in 1-RTT if the server rejects it | as for `resumption`, and takes 0-RTT, recorded with no time to warm up |
| `multiconnect` | each request on a connection of its own, one after another | as for `handshake` |
| `ecn` | as for `handshake`; its packets are marked ECT(0), as all are | as for `handshake` |
| `v2` | as for `handshake`, starting in version 1 and offering version 2 (RFC 9369) | as for `handshake`, switching a client that offers version 2 to it |
| `connectionmigration` | the runner gives it `transfer`: it moves to the server's preferred address, IPv6 first, once the handshake is confirmed and one of its connection IDs acknowledged | offers its own first IPv4 and IPv6 addresses on port 4434 as its preferred address, listens there too, and moves there once it has validated the client's path to it |

Everything else returns exit status 127, which the runner reports as
"not implemented". The runner gives several
testcases another's name: `blackhole`, `amplificationlimit`,
`transferloss`, `transfercorruption`, `rebind-port`, `rebind-addr`,
`ipv6` and the `goodput` and `crosstraffic` measurements are `transfer`
to both, `longrtt` is `handshake`, and `handshakeloss` and
`handshakecorruption` are `multiconnect`, and `connectionmigration` is
`transfer` to the client.

The server listens on `[::]:443`, which takes IPv4 as well, and the
client binds `::` and looks the server's name up for an address of
either family, so that it reaches `server6` for `ipv6`. A client the
NAT of `rebind-port` or `rebind-addr` moves is taken where it moves:
the server validates the new path, and the old one again, and goes on
sending there.

### With the ns-3 simulator

The testcases of loss, corruption, delay and bandwidth need the
runner's own `docker-compose.yml`, with the ns-3 simulator between the
client and the server. That takes Docker Engine 28.1 or later, for its
`interface_name:`, and Wireshark 4.4 or later for the runner's `tshark`.
Under the docker shim of podman 5.x, the compose errors out at
`interface_name:`, and with those lines stripped the simulator's
container starts but passes no packets on, so the local runs and the
job of `interop-runner.yml` stay on the sim-less compose; `interop.yml` runs this
compose on GitHub's hosted runner, with Docker.

`run_endpoint.sh` does what the simulator's endpoint image does in its
`setup.sh`: the routes to `193.167.0.0/16` and `fd00:cafe:cafe::/48` go
through the simulator, `.2` of the endpoint's network, the direct ones
go, and the checksum offload is turned off, as the simulator passes on
only datagrams whose checksums are valid; the client waits for the
simulator to listen on port 57832. The sim-less compose sets
`NETWORK_SIMULATOR=none`, which leaves all of that out. With the
offload off the kernel refuses GSO (EIO), and the runtime's socket sends
the datagrams of a Transmit one by one.

The upstream compose raises the endpoints' locked memory to 64 MiB. Where
the hard limit is lower, as in an LXD container (8 MiB), the containers
do not start; raiha locks no memory, so an override that lowers it is
enough:

```yaml
# memlock.yml, next to the runner's docker-compose.yml
services:
  server:
    ulimits:
      memlock: 8388608
  client:
    ulimits:
      memlock: 8388608
```

```sh
docker build -t localhost/raiha-interop:latest -f interop/Dockerfile .
cd tmp/quic-interop-runner
COMPOSE_FILE=docker-compose.yml:memlock.yml python run.py -c raiha -s raiha \
  -t handshakeloss,transferloss,handshakecorruption,transfercorruption,longrtt,blackhole,amplificationlimit,ecn,goodput,crosstraffic
COMPOSE_FILE=docker-compose.yml:memlock.yml python run.py -c raiha -s raiha \
  -t rebind-port,rebind-addr,connectionmigration,ipv6
```

`rebind-port`, `rebind-addr`, `connectionmigration` and `ipv6` need the
simulator too: the sim-less compose neither rebinds the client nor
carries IPv6.

The runner leaves the log directory and the networks of a run behind;
give each run a `--log-dir` of its own, and take the networks on
`193.167.x.x` down before the next.

Built with `--build-arg RAIHA_STARTUP=rapid_start`, the image
starts its paths with Rapid Start (`Congestion::Startup::RapidStart`);
under a tag and a name of its own in `implementations_quic.json`, the
goodput of the two can be set side by side.

## Environment variables

| variable | purpose |
|----------|---------|
| `ROLE` | `server` or `client` |
| `TESTCASE_SERVER` / `TESTCASE_CLIENT` | per-role testcase selector (`TESTCASE` inside the runner's containers) |
| `REQUESTS` | client only — the URLs to fetch, separated by spaces |
| `WWW` | server only — document root for static responses |
| `DOWNLOADS` | client only — directory to write fetched files into |
| `CERTS` | server only — directory containing `cert.pem` / `priv.key` |
| `QLOGDIR` | optional — emit qlog files to this directory |
| `SSLKEYLOGFILE` | optional — path for the standard TLS key log |
| `BIND_PORT` | server only — override the default port 443 |
| `RAIHA_STARTUP` | optional — `rapid_start` to start paths with Rapid Start |
