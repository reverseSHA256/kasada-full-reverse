# Kasada solve API — usage (the fp-proxy way)

This API never touches the protected site. **You** fetch every site request
(`/fp`, `ips.js`, `/tl`, `/mfc`) through **your own proxy**; the API only runs
the browser VM and builds the four Kasada headers. So the site sees one IP —
yours — on every leg, exactly like a real browser.

This works for **any** Kasada site, not just the two shipped configs. Nothing
site-specific lives in this flow: you pass the `/fp` body you fetched, the API
reads the challenge out of it and gives you back the `/tl` payload + headers.
The `config/*.json` files and the `/ct` route are only for the convenience
mode where the API fetches for you; the fp-proxy flow below needs none of it.


---

## 1. The flow (6 steps)

```
YOU (your sticky proxy)                 API (:8088)                  SITE
0. GET  /devices                   ──▶  pick a device's UA + hints
1. GET  /fp  (that UA)             ───────────────────────────────▶ x-kpsdk-ct, fp body
   (ips.js too, if the page names one)
2. POST /solve {device,fpUrl,fpBody,ipsUrl?,ipsBody?,pageUrl?,tz}
                                   ──▶  run the VM
                                   ◀──  {payload, headers, tlUrl, userAgent, clientHints, acceptLanguage}
3. POST tlUrl  (decoded payload, the headers, Content-Type
   application/octet-stream)       ───────────────────────────────▶ {"reload":true}, x-kpsdk-r (code 7),
                                                                     x-kpsdk-ct, x-kpsdk-st
4. GET  /mfc  (x-kpsdk-v, x-kpsdk-h:01; cross-site page: preflight OPTIONS first)
                                   ───────────────────────────────▶ x-kpsdk-h, x-kpsdk-fc
5. POST /cd {ct,st,h,fc,version,host}
                                   ──▶  build the proof
                                   ◀──  {x-kpsdk-ct, x-kpsdk-cd, x-kpsdk-v, x-kpsdk-h}
```

Steps 1, 3 and 4 **must** leave from the **same IP** (one sticky proxy
session) and carry the device user agent from step 0. Step 5 is local (no
network). Now send the protected request with the four headers from step 5.

- **`/mfc` details.** Page on the Kasada host (sso): plain `GET`, `Referer` = the page,
  `Sec-Fetch-Site: same-origin`, no `Origin`. Page on another host (twitch →
  `k.twitchcdn.net`): first `OPTIONS` with `Access-Control-Request-Method: GET`,
  `Access-Control-Request-Headers: x-kpsdk-h,x-kpsdk-v`, `Origin` = page origin;
  then the `GET` with `Origin`, `Referer` = page origin + `/`, `Sec-Fetch-Site: cross-site`.
  `h`/`fc` are not session-bound.
- **twitch `/mfc` hangs on most proxy exits** (in testing, about 3 exits in 4; `/fp` and the
  preflight still answer on the same exit). The hang is tied to the exit IP, so retrying on the
  same sticky exit does not help. Use `POST /Solver/cd {host, platform:"web", ct}` there: the API
  fetches `h`/`fc` itself. Give `/mfc` a short timeout (10 s).
- **Check every download is whole** before passing it on. A cut `ips.js` gives `ips_incomplete` (§6).
- **Verdict** is the first byte of `x-kpsdk-r` on the `/tl` reply: **7 = pass**
  (and body `{"reload":true}`). See §5.
- Rule: fetch `/fp`, `/tl`, `/mfc` yourself through the proxy; let the API do
  only `/solve` and `/cd`.

---

## 2. Endpoints

### `GET /devices`
Returns the pool. Each entry: `tag` (`mac` | `phone` | `edge`), `userAgent`,
`acceptLanguage`, `clientHints` (the `sec-ch-ua*` headers), `mobile`, `inMix`.
Use the device's `userAgent` on every leg you fetch; the headers you get back
are only valid with it.

### `POST /solve` — the network-free solve (step 2)
Request (JSON):

| field | needed | meaning |
|---|---|---|
| `device` | yes* | tag from `/devices`. *May be omitted on a flat ips-only call (defaults to the first device). |
| `fpUrl` | yes | the `/fp` URL you fetched (carries `x-kpsdk-v=<build>`). |
| `fpBody` | yes | the raw `/fp` response body. Base64 it in `fpBodyB64` if your client mangles bytes. |
| `ipsUrl` + `ipsBody` | ips sites | for sites that serve a separate `ips.js` (e.g. twitch). Send both, or neither for an inline challenge (e.g. sso). |
| `pageUrl` | see below | the page the browser is on. Optional for a known host or a same-origin embed (defaults to the fp origin); **required** when your real page is cross-origin to the Kasada host. |
| `tz` | yes† | IANA zone of your proxy exit (`Europe/Berlin`). †Or send `traceBody`. |
| `traceBody` | alt | raw `cloudflare.com/cdn-cgi/trace` fetched through the same exit, if you prefer it over `tz`. |

Response: `payload` (base64 — the `/tl` body to POST), `headers`
(`x-kpsdk-ct/-dt/-im/-v` to send on `/tl`), `tlUrl`, `userAgent`,
`acceptLanguage`, `clientHints`, `payloadBytes`, `elapsedMs`.

### `POST /cd` — the four headers (step 5, no network)
Request: `ct` + `st` (from the `/tl` reply headers), `h` + `fc` (from `/mfc`),
`version` (the build, `x-kpsdk-v`), `host` (the protected hostname).
Response: `x-kpsdk-ct`, `x-kpsdk-cd`, `x-kpsdk-v`, `x-kpsdk-h`. `cd` is
**single-use** — ask right before the request that needs it.

### Catmouse-shaped aliases (drop-in for a catmouse client)
`POST /Solver/solve` (same inputs, wrapped) and `POST /Solver/cd`
`{host, platform:"web", ct}`. On `/Solver/cd`, if you omit `h`/`version` the
API fetches the build and `/mfc` itself. Which site: the one you name with
`fpUrl` (or `tlUrl`) + `pageUrl` in the same call — any Kasada site — else the
container's configured site (sso/twitch). The one-file exe has no configured
site, so there `fpUrl` is required. Or send `h`, `fc` and `version` yourself
(from your own `/mfc` fetch) and nothing is fetched. See §4.

### Convenience routes (API uses the network — not the fp-proxy way)
- `GET /ct?device=&proxy=&fpUrl=&pageUrl=` and `POST /token {device, proxy, fpUrl, pageUrl}`:
  the API runs the whole flow itself through the proxy you pass. The site is the
  one `fpUrl` + `pageUrl` name (any Kasada site); without `fpUrl` it is the
  container's configured site. The one-file exe has no configured site: `fpUrl`
  is required there (`docs/EXE.md`). Returns `{reload, user_agent, x-kpsdk-ct, -cd, -v, -h}`.
- `GET /health`, `GET /devices`.

---

## 3. Minimal example (any site, inline challenge)

```bash
# 0. device
UA=$(curl -s $API/devices | jq -r '.[0].userAgent')
# 1. /fp through YOUR proxy, with that UA
curl -s --proxy "$PROXY" -A "$UA" "$FP_URL" -o fp.html -D fp.head
# 2. solve
curl -s $API/solve -d "{\"device\":\"mac\",\"fpUrl\":\"$FP_URL\",
  \"fpBody\":$(jq -Rs . < fp.html),\"tz\":\"Europe/Berlin\"}" -o solved.json
# 3. /tl through the proxy (payload + headers), expect {"reload":true}
# 4. /mfc through the proxy -> x-kpsdk-h, x-kpsdk-fc
# 5. /cd -> four headers, then hit the protected endpoint
```

Ready-made caller: **`api/example`** does all six steps.

```bash
cd api
go run ./example -api http://127.0.0.1:8088 \
  -device mac -tz Europe/Berlin \
  -page 'https://your.site/login' \
  -fp 'https://<kasada-host>/<ids>/fp?x-kpsdk-v=j-1.2.1001' \
  -proxy 'http://user:pass@host:port'
# add -cm to use the /Solver/* catmouse routes instead
```

---

## 4. Bringing a brand-new site

The fp-proxy flow needs nothing added — just send that site's `fpUrl`,
`fpBody` (+ `ipsUrl`/`ipsBody` if it uses `ips.js`), `pageUrl` and `tz`, then
forward `/tl` and `/mfc` yourself and call `/cd` with what they return. The
VM reads the challenge straight out of the body you pass.

The convenience routes (`/ct`, `/token`, `/Solver/cd` without `h`) also need
nothing added: name the site in the call with `fpUrl` + `pageUrl`. A site
config (`config/<name>.json`) only saves you sending those two on every call.
Shape:

```json
{ "url": "https://the.page/that/embeds/kasada",
  "user_agent": "...", "ua_version": 159, "h_state": "01",
  "kasada_config": { "p_js_path": "/<ids>/p.js", "fp_host": "<kasada-host>", "tl_host": "<kasada-host>" } }
```

Run that site's container with `CT_CONFIG=../config/<name>.json`.

---

## 5. Verdict codes (`x-kpsdk-r` first byte)

`x-kpsdk-r` looks like `1-Bw...`; decode the base64 after `-`, first byte:

| code | meaning | what to do |
|---|---|---|
| **7** | **pass** — body `{"reload":true}` | proceed; build `/cd`, send the request |
| 0 | challenge re-issued | the body was accepted but the site wants another round; re-solve with the new `/fp` |
| 1 | reject | fingerprint/headers refused: check UA matches on every leg, proxy IP reputation |
| −1 | could not decode (empty / reject shape) | usually `/fp` itself was blocked (429/empty) — the proxy IP is burnt or rate-limited |

---

## 6. Error codes (HTTP status + message)

### 400 — bad request (fix the inputs)
| message | cause |
|---|---|
| `body is not JSON` / `body is not gzip` | malformed request body / wrong `Content-Encoding` |
| `fpUrl and fpBody are required` | you sent neither the fp page nor its body |
| `fpBody has no Kasada challenge (<n> bytes, starts "...")` | the `/fp` fetch was **refused** (block page / 429) or you passed the wrong body; send the raw `/fp` response |
| `pageUrl is required` | cross-origin site with no `pageUrl` and no known default |
| `traceBody is required ...` | no `tz` and no `traceBody` |
| `tz "<x>" is not an IANA zone name (Area/City)` | use e.g. `Europe/Berlin`, not `CET`/`+01:00` |
| `send both ipsUrl and ipsBody, or neither ...` | you sent one of the ips pair |
| `fpUrl is not a URL` / `fetchedAt must be RFC 3339` | malformed field |
| `device "<x>" is not one of GET /devices` | unknown device tag |
| `ct and st (from the /tl response) are required` | `/cd` missing `ct`/`st` |
| `h (from /mfc), version and host are required` | `/cd` missing `h`/`version`/`host` |
| `host is required` / `ct is required (... at least 16 characters)` | `/Solver/cd` missing fields |
| `h and version are required (this API runs without site access)` | `/Solver/cd` on an API started with `CT_OFF=1` — send `h`, `fc`, `version` yourself |
| `site is required: send fpUrl ... this API has no default site` | `/ct`, `/token` or `/Solver/cd` on the one-file exe without `fpUrl` — name the site |
| `fpUrl "<x>" is not a Kasada URL (want https://<host>/<id>/<id>/fp)` / `pageUrl "<x>" is not a URL` | the site named in the call is malformed |
| `proxy is required: ?proxy=user:pass:host:port (or a proxy URL)` | the one-file exe never solves from its own address — send `proxy` |
| `host <x> is not this API's site (<y>): send h, fc and version yourself` | `/Solver/cd` with no `fpUrl` and a host that is not the configured site — add `fpUrl`, or send `h`/`fc`/`version` |
| `missing geo: tz (IANA zone of your exit) is required` | catmouse input with no `tz`/`traceBody` |
| `fpBodyB64 is not base64` / `kasadaRequest.ips is not base64` | bad base64 on a wrapped field |

### 401 — `missing or wrong x-api-key`
Set the `x-api-key` header to match the server's `API_KEY`.

### 422 — solve ran but produced nothing usable
| message | cause |
|---|---|
| `ips_incomplete: ipsBody is cut short (<n> bytes, no closing "})();") ...` | the `ips.js` download stopped early (proxies cut large bodies). A whole `ips.js` is ~700 KB and ends `})();`. **Fix: fetch `/fp` and `ips.js` again, retry.** Check your client's read error / `Content-Length`; do not pass a short body on |
| `the VM produced no /tl body: <tail>` | the challenge could not be solved. The tail names it: `no ips.js script tag` = the fp page had no challenge (refused / old exe); anything else = report it with the tail |
| `cd_platform_unproven: only platform web` | `/Solver/cd` with `platform` ≠ `web` |

### 499 — client went away while queued (no CPU spent). Harmless.

### 500 — internal (disk/temp). Check server logs.

### 502 — `/Solver/cd` auto-fetch of `/mfc` failed
The API tried to fetch `/mfc` from its own site and the exit was refused
(often IPv6-only exit → Kasada hosts are IPv4-only). Send `h`/`fc`/`version`
yourself, or use an IPv4 exit.

### 503 — `busy: every VM slot and queue place is taken, retry`
Back off and retry (`Retry-After: 1`). Raise `QUEUE`/slots if sustained.

---

## 7. Proxies

- Kasada hosts are **IPv4-only**: an IPv6-only exit gives `502` on CONNECT.
  Test an exit against the trace URL first.
- Use a **sticky** session so `/fp`, `/tl`, `/mfc` share one exit IP.
- `tz` must match the exit's country/zone, or send `traceBody` from that exit.
- Never commit proxy credentials. Pass them per call (`-proxy`, `?proxy=`,
  `CT_PROXY`); the server rewrites the `sess-<id>` field per solve and never
  logs credentials.
- Do not hammer one IP: repeated high-rate `/fp` fetches get the IP `429`'d
  (empty body, real Chrome too) for ~hours.

---

## 8. Running

```bash
docker compose up -d --build     # sso :8088, twitch :8089
# or native:
go build -o kasada ./cmd/kasada && cd api && go build -o solve-api . && ./solve-api
```

Env: `API_KEY`, `TOKEN_KEY`, `CT_PROXY` (convenience routes), `CT_MAX_CPM`,
`CT_CONFIG` (which site config), `QUEUE` (VM slots).

The one-file exe (`api/dist/`) carries no site: each call sends `fpUrl`,
`pageUrl` and `proxy`, and gets `reload`, `user_agent` and the four headers
back. Full guide: **`docs/EXE.md`**.
