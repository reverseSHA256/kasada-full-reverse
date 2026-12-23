<h1 align="center"><b>⚠️ THIS REPOSITORY IS NO LONGER MAINTAINED OR UPDATED ⚠️</b></h1>

# Kasada Solver in Go: full reverse engineering of the Kasada SDK (`x-kpsdk-ct`, `x-kpsdk-cd`)

[![CI](https://github.com/reverseSHA256/kasada-full-reverse/actions/workflows/ci.yml/badge.svg)](https://github.com/reverseSHA256/kasada-full-reverse/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/reverseSHA256/kasada-full-reverse?color=8957e5)](https://github.com/reverseSHA256/kasada-full-reverse/releases/latest)
[![Go](https://img.shields.io/github/go-mod/go-version/reverseSHA256/kasada-full-reverse?logo=go&logoColor=white&color=00ADD8)](go.mod)
[![License: BSD-3-Clause](https://img.shields.io/badge/license-BSD--3--Clause-blue.svg)](LICENSE)
[![Stars](https://img.shields.io/github/stars/reverseSHA256/kasada-full-reverse?style=social)](https://github.com/reverseSHA256/kasada-full-reverse/stargazers)

**kasada-full-reverse** is an open-source **Kasada solver** written in pure Go.
It reimplements the whole Kasada bot-protection SDK: the `p.js` loader, the live
`ips.js` challenge, the **bytecode VM**, the **browser fingerprint**, the cipher
and the **proof of work (PoW)**. From one `/fp` response it builds the `/tl`
body and all four Kasada request headers:

```
x-kpsdk-ct   x-kpsdk-cd   x-kpsdk-v   x-kpsdk-h
```

It needs no browser, no Puppeteer or Playwright, no Node.js and no CDP. A
network-free HTTP API answers in about 0.4 s. **[Download a prebuilt binary](https://github.com/reverseSHA256/kasada-full-reverse/releases/latest)**
for Windows, macOS or Linux, or run it in Docker.

**Questions? Telegram: [@Azurecap](https://t.me/Azurecap)**

> [!WARNING]
> **Research and education only.** This repository documents how a commercial
> anti-bot system works. Use it only against systems you own or are authorised
> to test, and follow the terms of service of every site you touch. The authors
> accept no liability for misuse.

---

## Contents

- [Features](#features)
- [How it works](#how-it-works)
- [Download](#download)
- [Quick start](#quick-start)
- [The default flow (you fetch, the API computes)](#the-default-flow)
- [Other ways to run](#other-ways-to-run)
- [Configuration](#configuration)
- [Repository layout](#repository-layout)
- [Development](#development)
- [Documentation](#documentation)
- [FAQ](#faq)
- [Questions and support](#questions-and-support)
- [Sponsors](#sponsors)
- [License](#license)

---

## Features

- **Whole SDK in Go.** The VM interpreter (about 220 files in `vm/`) runs the
  live, rotating `ips.js` bytecode directly. It derives each delivery's decoder
  profile, handler layout and cipher module at run time, so a rotation needs
  no code change.
- **Real-device fingerprints.** There are three device profiles, each measured
  on real hardware: **Mac Chrome**, an **Android phone (Chrome)** and
  **Windows Edge**. Each has its own user agent, client hints, canvas, WebGL,
  audio, fonts, media capabilities, window shape and header order. Pick one per
  call or let the pool take turns.
- **Browser-identical transport.** TLS, HTTP/2 and cookies all go through
  [`bogdanfinn/tls-client`](https://github.com/bogdanfinn/tls-client) with a
  Chrome profile.
- **Network-free solve API.** You make every site request through your own
  proxy. The API only runs the VM and builds the headers, so the site sees one
  IP on every leg.
- **Works on any Kasada site.** The challenge is read out of the `/fp` body
  you send. A site config is only needed for the convenience routes.
- **Fast and light.** The VM child uses about 0.27 s of CPU per solve. A
  network-free solve answers in about 0.4 s.
- **Easy to deploy.** Docker Compose, a single native binary, or a one-file exe
  (macOS / Windows) with the solver built in.

## How it works

```
             ┌─────────────────────── your process / your proxy ───────────────────────┐
             │                                                                         │
  site  ◀──  │  1. GET /fp            3. POST /tl (payload)        4. GET /mfc         │
             │        │                      ▲                           │             │
             └────────┼──────────────────────┼───────────────────────────┼─────────────┘
                      ▼                      │                           ▼
             ┌─────────────────────────── solve-api (api/) ──────────────────────────────┐
             │  2. POST /Solver/solve ─▶ kasada-vm-child (cmd/kasada + vm/)              │
             │        device profile + fp body ─▶ VM runs ips.js ─▶ /tl body + headers  │
             │  5. POST /Solver/cd    ─▶ proof of work + cd ─▶ the four headers         │
             └───────────────────────────────────────────────────────────────────────────┘
```

1. **`/fp`**: Kasada serves the challenge page. It carries the bytecode inline
   or names a separate `ips.js`.
2. **VM**: `vm/` decodes the delivery and runs it against a modelled browser
   (`cmd/kasada`, one file per device profile). Out come the encrypted
   fingerprint body and the `x-kpsdk-ct/-dt/-im/-v` headers for `/tl`.
3. **`/tl`**: the site checks the body. Success is `{"reload":true}`, and the
   first byte of `x-kpsdk-r` is **7**.
4. **`/mfc`** gives the proof-of-work settings (`x-kpsdk-h`, `x-kpsdk-fc`).
5. **`cd`**: the proof of work is solved locally, giving a single-use
   `x-kpsdk-cd`. Send the four headers on the protected request.

Verdict codes (first byte of `x-kpsdk-r`):

| | meaning |
| --- | --- |
| ![7 pass](https://img.shields.io/badge/7-pass-2ea44f) | accepted, body `{"reload":true}` |
| ![0 again](https://img.shields.io/badge/0-again-d4a72c) | solve again with a new `/fp` |
| ![1 reject](https://img.shields.io/badge/1-reject-d73a49) | fingerprint or headers refused |

More in [docs/USAGE.md §5](docs/USAGE.md).

## Download

Prebuilt one-file binaries are on the
**[Releases page](https://github.com/reverseSHA256/kasada-full-reverse/releases/latest)**.
The VM child is built in, so there is nothing else to install:

| platform | file |
| --- | --- |
| Windows x64 | `solve-api-windows-amd64.exe` |
| macOS Apple Silicon | `solve-api-darwin-arm64` |
| macOS Intel | `solve-api-darwin-amd64` |
| Linux x64 | `solve-api-linux-amd64` |
| Linux ARM64 | `solve-api-linux-arm64` |

Check the download against `SHA256SUMS.txt`, start the binary, then call
`http://127.0.0.1:8088`. The full guide is in [docs/EXE.md](docs/EXE.md).
> [!TIP]
> On macOS and Linux, run `chmod +x` on the file first. On macOS, clear the
> quarantine flag: `xattr -d com.apple.quarantine solve-api-darwin-*`.

## Quick start

Requirements: **Go 1.27+**, or Docker.

```bash
git clone https://github.com/reverseSHA256/kasada-full-reverse.git
cd kasada-full-reverse

# Docker: two containers, one per sample site config
docker compose up -d --build        # 127.0.0.1:8088 and 127.0.0.1:8089
curl -s http://127.0.0.1:8088/health
curl -s http://127.0.0.1:8088/devices | jq '.[].tag'
```

Native build:

```bash
go build -o kasada ./cmd/kasada                 # VM child
cd api && go build -o solve-api .               # HTTP API
KASADA_BIN=../kasada ./solve-api                # listens on 127.0.0.1:8088
```

## The default flow

You do every site request through **your own sticky proxy**. The API never
contacts the site.

```
0. GET  /devices                      -> UA + client hints of mac | phone | edge
1. you: GET /fp (and ips.js, if the page names one) with that UA
2. POST /Solver/solve  {fpUrl, fpBody | ipsUrl+ipsBody+ctToken, pageUrl, tz, device}
                       -> {payload (base64), ctHeader, dtHeader, imHeader, kpsdkV, tlUrl, userAgent}
3. you: POST tlUrl (decoded payload + those headers)  -> {"reload":true}, new x-kpsdk-ct
4. POST /Solver/cd     {host, platform:"web", ct, device, fpUrl, pageUrl}
                       -> {x-kpsdk-ct, x-kpsdk-cd, x-kpsdk-v, x-kpsdk-h}
```

> [!IMPORTANT]
> Steps 1 and 3 must use the **same exit IP** and the **device's user agent**.

`tz` is the IANA zone of that exit (`Europe/Berlin`). You can send `traceBody`
instead (a `cloudflare.com/cdn-cgi/trace` fetched through the same exit).

A ready-made caller does every step:

```bash
cd api
go run ./example -api http://127.0.0.1:8088 -cm \
  -device mac -tz Europe/Berlin \
  -fp   'https://<kasada-host>/<id>/<id>/fp' \
  -page 'https://your.site/login' \
  -proxy 'http://user:pass@host:port'
```

Output:

```
tl   dev=mac   200  body "{\"reload\":true}"  r=1-BwR1RnU  code=7  PASS  total=1418ms api=418ms
cd   success=true  x-kpsdk-ct 182  x-kpsdk-cd 140  x-kpsdk-v j-1.2.1020  x-kpsdk-h 30 (lengths)
```

Every field, the `/mfc` request shape and every error message are in
**[docs/USAGE.md](docs/USAGE.md)**.

## Other ways to run

| route | who fetches the site | use it for |
| --- | --- | --- |
| `POST /Solver/solve` + `/Solver/cd` | you | **default**; catmouse-compatible request shape |
| `POST /solve` + `/cd` | you | the same thing with flat field names |
| `POST /token`, `GET /ct` | the API, through the `proxy` you pass | one call that returns `{reload, user_agent, x-kpsdk-ct, -cd, -v, -h}` |
| one-file exe | the API, through your proxy | Windows / macOS / Linux without Go or Docker: [docs/EXE.md](docs/EXE.md) |

```bash
curl -s http://127.0.0.1:8088/token -H 'Content-Type: application/json' -d '{
  "fpUrl":   "https://<kasada-host>/<id>/<id>/fp",
  "pageUrl": "https://your.site/login",
  "proxy":   "user:pass:host:port",
  "device":  "edge"
}'
```

## Configuration

Environment variables for `solve-api`:

| name | meaning | default |
| --- | --- | --- |
| `API_ADDR` | listen address | `127.0.0.1:8088` |
| `API_KEY` | callers must send `x-api-key: <value>` | off |
| `KASADA_BIN` | path to the VM child binary | `../kasada` |
| `API_SLOTS` / `API_QUEUE` | concurrent VM runs / waiting places | CPU-based |
| `CT_CONFIG` | site config for the convenience routes | `../config/sso.json` |
| `CT_PROXY` | default proxy for `/ct` and `/token` (`user:pass:host:port` or URL) | direct |
| `CT_MAX_CPM` | at most n solve starts a minute | off |
| `CT_POOL` / `CT_RETRIES` | concurrent `/ct` calls / retries on a fail | 150 / 2 |
| `CT_OFF` | `1` = never touch the network (`/Solver/cd` then needs `h`, `fc`, `version`) | off |

Site configs (`config/*.json`) are only for `/ct`, `/token` and `/Solver/cd`
without `h`. You can also name the site in the call with `fpUrl` + `pageUrl`.
Shape:

```json
{
  "url": "https://the.page/that/embeds/kasada",
  "user_agent": "Mozilla/5.0 ...",
  "ua_version": 159,
  "h_state": "01",
  "kasada_config": {
    "p_js_path": "/<id>/<id>/p.js",
    "fp_host": "<kasada-host>",
    "tl_host": "<kasada-host>"
  }
}
```

### Proxies

- Kasada hosts are **IPv4-only**. An IPv6-only exit fails on CONNECT.
- Use a **sticky** session: `/fp`, `/tl` and `/mfc` must share one exit.
  The solver rewrites `sess-<id>` / `session-<id>` fields per solve.
- Never commit proxy credentials. `config/proxies*.txt` is git-ignored.

## Repository layout

```
api/              HTTP solve API (own Go module)
  main.go           POST /solve, /cd, GET /devices, /health (network-free core)
  catmouse.go       POST /Solver/solve, /Solver/cd
  ct.go             GET /ct, POST /token (the API fetches through your proxy)
  bundle.go         -tags bundle: VM child built into the one-file exe
  example/          reference caller for every step of the flow
  build-exe.sh      one-file exe for macOS / Windows
  load.sh, ctload.sh  load scripts
cmd/kasada/       VM child (`-mode kasada-vm-child`), device profiles, browser model,
                  transport (tls-client), offline research and audit modes
cmd/vmtool/       bytecode CLI: extract, analyze, disasm, xref, decompile, flow
cmd/reference/    original-code probes (goja) used as oracles in tests
vm/               pure-Go VM library: decoder, handlers, cipher, PoW, JS value model
source/           reference SDK input (p.js, extracted bytecode, string table)
config/           sample site configs (sso.json, twitch*.json)
Dockerfile, docker-compose.yml
```

Device profiles live in `cmd/kasada/live{mac,mobile,edge}*.go` and their
generated `*data.go` files. Pool order is fixed (Mac 0, phone 1, Edge 2). A new
device is one profile file plus a generated data file, appended in one place.
Do not append it from the profile file's own `init`, because then file-name
order would change the index.

## Development

```bash
go vet ./... && (cd api && go vet ./...)
go test ./...  && (cd api && go test ./...)
gofmt -l cmd vm api
```

- A few tests open local ports. A few read optional saved deliveries and skip
  when those are missing.
- The `vmtool` CLI helps with new builds:
  `go run ./cmd/vmtool disasm -source source | head`.
- After a Chrome version bump, update the UA and `appVersion` strings,
  `UAMajor`, `uaFullVersion` and `config/*.json`.
  `cmd/kasada/greasebrands.go` builds the `sec-ch-ua` brands from Chromium's
  shuffle rule.
- Gate every VM change on byte-identical `/tl` bodies for a fixed input.

## Documentation

- [docs/USAGE.md](docs/USAGE.md): API reference: flow, endpoints, verdict codes, every error.
- [docs/EXE.md](docs/EXE.md): the one-file exe for Windows / macOS / Linux.

## FAQ

**What is Kasada?**
Kasada is a commercial bot-detection service. A protected page loads `p.js`.
That loads an obfuscated bytecode program (`ips.js`), which fingerprints the
browser and posts the result to `/tl`. Later requests must carry the
`x-kpsdk-*` headers.

**What are `x-kpsdk-ct`, `x-kpsdk-cd`, `x-kpsdk-v` and `x-kpsdk-h`?**
- `ct` is the session token from `/tl`.
- `cd` is a single-use proof-of-work answer, built from the `/mfc` settings.
- `v` is the SDK build, for example `j-1.2.1020`.
- `h` is the value from `/mfc` that goes back with the `cd`.

This project builds all four headers.

**How do I know a solve passed?**
The `/tl` reply body is `{"reload":true}` and the first byte of `x-kpsdk-r`
is `7`. Code `0` means challenge again, and `1` means reject.

**Does it need a headless browser?**
No. The VM, fingerprint, cipher and PoW are pure Go. TLS and HTTP/2 use
`tls-client` with a Chrome profile.

**Which sites does it work on?**
In the default flow you pass the site's `/fp` URL and body. The challenge is
read out of that body, so no per-site code is needed.

**What happens when Kasada rotates `ips.js`?**
The decoder profile, handler layout and cipher module are derived from each
delivery at run time, so normal rotations need no code change. A new Chrome
version only needs the user-agent strings updated.

## Questions and support

**Questions? Telegram: [@Azurecap](https://t.me/Azurecap)**

**Like the work, or want to say thanks?** Tips are welcome:

| coin | address |
| --- | --- |
| Bitcoin (BTC) | `128KFeCCAFy3umezUrgRLWyTjC4TAmHFdF` |
| Ethereum (ERC-20) | `0x15833f285f0f79aba39a19b42fb63ff282fc26f0` |
| Solana (SOL) | `7ohjp3Cb4NYVG5bNMsojuCUeEnXZgQsEa4AsQHoM4WJc` |
| Litecoin (LTC) | `LYmn6RE6tTUsbZU1PDANd41QVkiZyPh1bK` |

## Sponsors

<a href="https://t.me/azuresolvess_bot"><img src="docs/img/sponsor-azuresolver.png" alt="Azuresolver" width="120"></a>

**Solve reCAPTCHA in less than 2 seconds**

**Azuresolver** delivers fast, reliable
CAPTCHA solving built for automation at scale.

With simple API integration, consistent performance, and competitive pricing,
it's an easy way to keep your workflows moving without delays.

**Telegram bot: [@azuresolvess_bot](https://t.me/azuresolvess_bot)**

---

<a href="https://vaultproxies.net/"><img src="docs/img/sponsor-vaultproxies.gif" alt="VaultProxies.com, $1/GB" width="400"></a>

| Service | Pricing | Features |
| --- | --- | --- |
| 🔮 VaultProxies | $1.00/GB residential | Residential · IPv6 · Residential Unlimited · Datacenter |
| 🌑 NullProxies | $0.75/GB residential | Residential · Residential Unlimited · DC Unlimited · Mobile Proxies |
| ⚡ StrikeProxy | $0.75/GB residential | Residential · Residential Unlimited · DC Unlimited · Mobile Proxies |

**Get proxies: [vaultproxies.net](https://vaultproxies.net/)**

## License

[BSD 3-Clause](LICENSE). Third-party Go modules keep their own licenses.
Kasada and its SDK are the property of their owners. The files in `source/`
are kept for interoperability research only.
