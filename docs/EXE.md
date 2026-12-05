# solve-api one-file exe: how to use

One file, nothing to install. It holds the solver inside. It holds **no site**:
you name the site on every call, so it works for any Kasada site.

Download it from the [Releases page](https://github.com/reverseSHA256/kasada-full-reverse/releases/latest), or build it (needs Go 1.27): `cd api && ./build-exe.sh` for this machine, `./build-exe.sh windows amd64` for Windows. Files land in `api/dist/`:

| file | for |
|---|---|
| `solve-api-windows-amd64.exe` | Windows 64-bit |
| `solve-api-darwin-arm64` | Mac (Apple chip) |
| `solve-api-darwin-amd64` | Mac (Intel) |
| `solve-api-linux-amd64` | Linux x64 |
| `solve-api-linux-arm64` | Linux ARM64 |

Build them again after a code change.

---

## 1. Start it

Double-click it, or run it in a terminal. It asks one thing:

```
Threads (calls at once) [150]:
```

Press Enter for 150, or type a number. Then it prints:

```
/ct + /token: 150 calls at once, no default site: every call names its site (fpUrl, pageUrl)
/ct egress: the caller's proxy, required on every call (?proxy=user:pass:host:port)
solve-api on http://127.0.0.1:8088  devices 3 ...
```

It now listens on `http://127.0.0.1:8088`. Leave the window open.

Optional settings (environment variables, set before start):

| name | meaning | default |
|---|---|---|
| `API_ADDR` | address and port to listen on | `127.0.0.1:8088` |
| `CT_POOL` | threads; set it to skip the question | asks, 150 |
| `CT_RETRIES` | extra tries when a solve does not pass | 2 |
| `API_KEY` | callers must send header `x-api-key: <value>` | off |
| `CT_PROXY` | one proxy for every call; a call may then leave `proxy` out | none |

Windows example: `set API_ADDR=0.0.0.0:9000` then `solve-api-windows-amd64.exe`.

---

## 2. What you must know about your site

Two URLs. Find both once, in the browser's network tab, on the page you want.

| field | what it is | example |
|---|---|---|
| `fpUrl` | the request that ends in `/fp` | `https://<kasada-host>/<id>/<id>/fp` |
| `pageUrl` | the page that was open when `/fp` loaded | `https://your.site/login` |

- The `?x-kpsdk-v=...` part of `fpUrl` may be left off. The exe reads the live build itself.
- The `/tl` or `/p.js` URL of the same folder works in place of the `/fp` URL.
- `pageUrl` may be left out when the page is on the same host as `/fp`. Send it when the page is on another host.

---

## 3. One call: send the site and your proxy, get the four headers

```
POST http://127.0.0.1:8088/token
Content-Type: application/json

{
  "fpUrl":   "https://<kasada-host>/<id>/<id>/fp",
  "pageUrl": "https://your.site/login",
  "proxy":   "user:pass:host:port",
  "device":  "mac"
}
```

| field | needed | meaning |
|---|---|---|
| `fpUrl` | yes | the site (§2) |
| `pageUrl` | see §2 | the page that embeds Kasada |
| `proxy` | yes | your proxy: `user:pass:host:port`, `host:port`, or a URL `http://user:pass@host:port`. Every site request of this call leaves through it |
| `device` | no | `mac`, `phone` or `edge`. Left out: the three take turns |

The same call as a GET (URL-encode the values): `/token?fpUrl=...&pageUrl=...&proxy=...&device=mac`.
`/ct` is the same endpoint under a second name.

Answer on a pass (HTTP 200):

```json
{
  "reload": true,
  "user_agent": "Mozilla/5.0 ...",
  "x-kpsdk-ct": "...",
  "x-kpsdk-cd": "...",
  "x-kpsdk-v":  "j-1.2.1020",
  "x-kpsdk-h":  "..."
}
```

Send your protected request with those four headers, **the same `user_agent`**, and **the same proxy**.
`x-kpsdk-cd` is good for one request. For the next request ask for a new one (§5).

Answer on a fail: `{"reload": false}`. The reason is printed in the exe's window.

curl:

```bash
curl -s http://127.0.0.1:8088/token -H 'Content-Type: application/json' -d '{
  "fpUrl": "https://<kasada-host>/<id>/<id>/fp",
  "pageUrl": "https://your.site/login",
  "proxy": "user:pass:host:port",
  "device": "mac"
}'
```

Windows `cmd` (double quotes, escaped inside):

```
curl -s http://127.0.0.1:8088/token -H "Content-Type: application/json" -d "{\"fpUrl\":\"https://<kasada-host>/<id>/<id>/fp\",\"pageUrl\":\"https://your.site/login\",\"proxy\":\"user:pass:host:port\",\"device\":\"mac\"}"
```

---

## 4. Other way: you fetch, the exe only computes

Use this when your own code must make every site request (your own HTTP client, your own sticky session).
The exe never contacts the site in steps 0-4.

```
0. GET  /devices                      -> user agent + client hints of mac | phone | edge
1. you: GET fpUrl through your proxy, with that user agent
   you: GET ips.js too, if the /fp page names one (a <script src="...ips.js...">)
2. POST /Solver/solve  {fpUrl, fpBody, pageUrl, tz, device}            (inline challenge)
                       {ipsUrl, ipsBody, ctToken, tz, device}          (ips.js site)
        -> {payload (base64), ctHeader, dtHeader, imHeader, kpsdkV, tlUrl, userAgent}
3. you: POST tlUrl through the same proxy, body = decoded payload,
        headers x-kpsdk-ct / x-kpsdk-dt / x-kpsdk-im / x-kpsdk-v, Content-Type application/octet-stream
        -> body {"reload":true}, and a new x-kpsdk-ct header
4. POST /Solver/cd  {host, platform:"web", ct, device, fpUrl, pageUrl}
        -> {success, cd, headers: {x-kpsdk-ct, x-kpsdk-cd, x-kpsdk-v, x-kpsdk-h}}
```

- `tz` is the time zone of your proxy exit, as `Area/City` (`America/Toronto`).
- `ctToken` is the `x-kpsdk-ct` header of the `/fp` answer.
- `ct` in step 4 is the `x-kpsdk-ct` header of the `/tl` answer.
- Steps 1 and 3 must leave from the same IP with the device's user agent.
- **Step 4 needs `fpUrl`** (the exe has no site of its own). With it the exe fetches the build and `/mfc` itself.
  That one fetch does not go through your proxy unless `CT_PROXY` is set. To keep it off the exe's own
  address, fetch `/mfc` yourself and send `h`, `fc` and `version` in step 4 in place of `fpUrl`.

Field lists, the `/mfc` request and every error text: `docs/USAGE.md`.

---

## 5. A new cd for the next request

`x-kpsdk-cd` is single-use. Keep the `x-kpsdk-ct` you got and ask:

```bash
curl -s http://127.0.0.1:8088/Solver/cd -d '{
  "host": "your.site", "platform": "web", "ct": "<x-kpsdk-ct>",
  "device": "mac", "fpUrl": "https://<kasada-host>/<id>/<id>/fp", "pageUrl": "https://your.site/login"
}'
```

`device` must be the one the ct was solved with.

---

## 6. Errors

| status | answer | meaning | do |
|---|---|---|---|
| 400 | `site is required: send fpUrl ...` | the call named no site | add `fpUrl` (§2) |
| 400 | `fpUrl "..." is not a Kasada URL ...` | not `https://<host>/<id>/<id>/fp` | copy the real `/fp` URL |
| 400 | `pageUrl "..." is not a URL` | bad `pageUrl` | send a full `https://` URL |
| 400 | `proxy is required ...` | no `proxy` on the call | add `proxy` |
| 400 | `proxy: ...` | proxy line not understood | use `user:pass:host:port` or a URL |
| 400 | `device "x" is not one of GET /devices` | unknown device | `mac`, `phone` or `edge` |
| 401 | `missing or wrong x-api-key` | the exe was started with `API_KEY` | send header `x-api-key: <value>` |
| 502 | `{"reload":false}` | no pass after the retries | read the exe window; try another proxy exit |
| 503 | `{"reload":false}` | `/fp` came back 429 and empty: the site refuses that IP | change the proxy exit, slow down |

Common causes of a 502, as the exe window prints them:

- `p.js 4xx/5xx`: `fpUrl` is wrong, or the proxy cannot reach the host.
- `proxyconnect ...` / `EOF`: the proxy refused the connection. Kasada hosts are IPv4 only; an IPv6-only exit fails.
- `/tl passed but /mfc failed`: that exit hangs on `/mfc`. Retry; a new exit usually works.
- `r_code` 1 in `last`: the site rejected the body. Check `pageUrl` is the real page.

---

## 7. Rules that keep it passing

- One proxy exit per solve. A rotating gateway that changes IP between requests can fail; use a sticky session if your provider has one.
- Use the returned `user_agent` and the same proxy on the protected request.
- Do not hammer one IP: about 1,000 solves an hour from one address got it refused for hours.
- Never put proxy passwords in files you share. Pass them per call.
