# BetterDesk

Modified version of the BetterDesk server that connects technicians with computers in Customer Monitor and
CDESK. This repository contains only the server, not the applications that connect to it.

| | |
|---|---|
| This version | `3.5.4-cdesk.8861`, published 2026-12-28 |
| Based on | [UNITRONIX/BetterDesk](https://github.com/UNITRONIX/BetterDesk) `v3.5.4` |
| Modified | since October 2026, see the list below |

Every image we deploy has a tag here with the same name, so you can always get the source of the version
you are connected to. Each version is one commit without our internal history. The deployment scripts for
our own servers are not part of the program and are not included.

This is not the upstream project. For a general purpose server, its documentation and support, use
[UNITRONIX/BetterDesk](https://github.com/UNITRONIX/BetterDesk).

## What we changed

- **Peers without a UDP address.** `PunchHoleResponse.socket_addr` is filled from the transport the target
  registered on. Clients connected only over WebSocket ended with "ID does not exist" before
  (`betterdesk-server/signal/punch_addr.go`).
- **Authorization of targets.** With `CM_AUTHZ_DIR` set, the server connects only to hosts that a trusted
  service authorized for one support request. Without it the server behaves as before. The model and the
  file format are described in `betterdesk-server/cmauthz/cmauthz.go`; the changes elsewhere are marked
  `CMBetterDesk:`.
- **`AddrMangle` compatible with RustDesk**, so a host sees the real address of the other side
  (`betterdesk-server/crypto/addr_mangle.go`).
- **Audit of connections** written by the server (`betterdesk-server/signal/connection_audit.go`).
- **Bridge between Web Remote and WebSocket desktops**, experimental and off by default
  (`betterdesk-server/relay/mixed.go`).
- **Security fixes** in the server and the web console: access to devices, organizations and tickets,
  API keys, session tokens, identity of devices that send reports.

## Build

```bash
docker build \
  --build-arg BETTERDESK_PRODUCT_VERSION="3.5.4-cdesk.8861" \
  --build-arg BETTERDESK_IMAGE_VERSION="3.5.4-cdesk.8861" \
  -t betterdesk:"3.5.4-cdesk.8861" .
```

Tests:

```bash
docker run --rm -v "$PWD/betterdesk-server:/src" -w /src golang:1.26 sh -c 'go vet ./... && go test ./...'
docker run --rm -v "$PWD/web-nodejs:/src:ro" node:24 \
  sh -c 'cp -r /src /app && cd /app && npm ci --no-audit --no-fund && npx jest --ci --forceExit'
```

## Run

`docker-compose.yml` runs the server behind a reverse proxy with WebSocket on port 443, the way we use it:

```bash
cp sample.env .env    # fill in the domain and the address of the proxy
docker compose up -d
```

`nginx.conf.example` contains the locations for nginx. The key of the server and its database are in
`./data`; keep a backup, clients stop working when the key changes.

In a RustDesk client set the ID server and the relay server to `wss://<domain>/ws/id` and
`wss://<domain>/ws/relay`, the key to the public key of the server, and turn on *Use WebSocket*.

## License

[GNU Affero General Public License v3](LICENSE). Modifications Copyright © 2026 Inova Logic, s.r.o. The original
copyright and licensing notices are in [NOTICE](NOTICE). Third-party components remain subject to their own licenses.

"RustDesk" is a trademark of the RustDesk Team. Neither the RustDesk Team nor the author of BetterDesk
endorses this fork.
