#!/bin/bash
# share.sh: run solve-api behind a Cloudflare quick tunnel so a friend gets ct
# tokens without ever seeing this machine's IP. Prints ONE friend URL.
#
#   ./share.sh                 # makes a random key
#   TOKEN_KEY=mysecret ./share.sh
#
# The friend calls:  https://<random>.trycloudflare.com/token?key=<KEY>
# and gets back only:  {"x-kpsdk-ct","x-kpsdk-cd","x-kpsdk-v","x-kpsdk-h","reload","user_agent"}
#
# Your home IP stays hidden: the friend talks to Cloudflare, Cloudflare talks
# to this box through an outbound tunnel. The key stops strangers who find the
# URL from spending your IP's solve budget (it blocks after ~1,000/hour).
# Ctrl+C stops both the tunnel and the server.
set -e
cd "$(dirname "$0")"
PORT=${PORT:-8088}
KEY=${TOKEN_KEY:-$(LC_ALL=C tr -dc 'a-z0-9' </dev/urandom | head -c 16)}

command -v cloudflared >/dev/null || { echo "install first: brew install cloudflared"; exit 1; }

# Clear any stale server/tunnel from a past run so the port is free (a leftover
# solve-api holding :PORT would make the tunnel 502).
pkill -f "solve-api" 2>/dev/null && sleep 1 || true
pkill -f "cloudflared tunnel" 2>/dev/null || true

go build -o solve-api .

echo "building a fresh kasada solver..."; ( cd .. && go build -o kasada ./cmd/kasada )

API_ADDR=127.0.0.1:$PORT TOKEN_KEY=$KEY ./solve-api >/tmp/share-api.log 2>&1 &
API=$!
trap 'kill $API $TUN 2>/dev/null' EXIT INT TERM
for i in $(seq 40); do curl -s -o /dev/null http://127.0.0.1:$PORT/health && break; sleep 0.5; done

echo "starting Cloudflare tunnel..."
cloudflared tunnel --url http://127.0.0.1:$PORT >/tmp/share-tunnel.log 2>&1 &
TUN=$!
URL=""
for i in $(seq 60); do
  URL=$(grep -oE 'https://[a-z0-9-]+\.trycloudflare\.com' /tmp/share-tunnel.log | head -1)
  [ -n "$URL" ] && grep -q 'Registered tunnel connection' /tmp/share-tunnel.log && break
  sleep 0.5
done
[ -z "$URL" ] && { echo "tunnel did not come up; see /tmp/share-tunnel.log"; exit 1; }
sleep 3  # let Cloudflare's edge finish routing the new hostname

echo
echo "=================================================================="
echo " Give your friend ONLY this URL:"
echo
echo "   $URL/token?key=$KEY"
echo
echo " Each call returns the 4 headers (x-kpsdk-ct, -cd, -v, -h), reload and user_agent."
echo " Send them ONLY with that user_agent. x-kpsdk-cd is good for ONE request: call again for the next."
echo " device:  add &device=mac | phone | edge   (default random)"
echo " Your IP is hidden behind Cloudflare. Ctrl+C here stops it."
echo "=================================================================="
wait $TUN
