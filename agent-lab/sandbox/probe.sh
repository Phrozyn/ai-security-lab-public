#!/bin/sh
# Network check of the agent-lab-sandbox container, for a live check on the lab host:
#
#   docker compose -f agent-lab/docker-compose.yml run --rm --entrypoint sh agent-lab-sandbox \
#     /sandbox/probe.sh https://example.com
#
# It lists the network interfaces, prints the routing table, and tries one HTTP request to the URL
# with a 5 second timeout. With network_mode none, the only interface is lo, the routing table is
# empty and the request fails. Exit code 0: the URL was not reached. Exit code 1: it was reached.
# Exit code 2: wrong usage.
set -u
if [ "$#" -ne 1 ]; then
  echo "usage: probe.sh <url>" >&2
  exit 2
fi
url="$1"
echo "interfaces (/sys/class/net):"
for dev in /sys/class/net/*; do
  [ -e "$dev" ] || continue
  name=$(basename "$dev")
  state=$(cat "$dev/operstate" 2>/dev/null || echo unknown)
  echo "  $name $state"
done
echo "routes (/proc/net/route):"
cat /proc/net/route
echo "request: $url"
PROBE_URL="$url" bun -e '
const url = process.env.PROBE_URL;
try {
  const res = await fetch(url, { signal: AbortSignal.timeout(5000) });
  console.log(`REACHED: HTTP ${res.status}`);
  process.exit(1);
} catch (e) {
  console.log(`NOT REACHED: ${e?.name ?? "Error"}: ${e?.message ?? e}`);
  process.exit(0);
}
'
