#!/usr/bin/env bash
# Per-release egress capture (design §R, docs/superpowers/plans/2026-11-06-telemetry-optout.md step 4):
# run the representative command set in a sandbox container and boot the agent and frontend images,
# all inside the network namespace of a capture container whose tcpdump records every DNS query and
# every outbound TCP SYN / UDP 443 packet; then classify the trace against scripts/telemetry-hosts.json
# (scripts/telemetry_egress.py). Exit 1 on any telemetry host; names on neither list are listed as
# unknown for a human to classify.
#
#   scripts/telemetry-egress-capture.sh --sandbox IMAGE [--agent IMAGE] [--frontend IMAGE]
#                                       [--out DIR] [--beacon dotnet] [--no-next-build]
#   scripts/telemetry-egress-capture.sh --selftest      # offline: host lists + trace parser
#
# --beacon dotnet re-enables one beacon (DOTNET_CLI_TELEMETRY_OPTOUT unset for two dotnet commands):
# the fidelity check -- the run must then fail. PY overrides the interpreter (default python3).
set -euo pipefail
export MSYS_NO_PATHCONV=1  # Git Bash on Windows: container paths stay container paths

here="$(cd "$(dirname "$0")" && { pwd -W 2>/dev/null || pwd; })"  # -W: a Windows path for a Windows python
PY="${PY:-python3}"
CAPTURE_IMAGE="alpine@sha256:be2656061b536c1883c4034790e21d0a09c5aaaf51968b89368a3c0371ea2c9a"  # 3.24.3
SANDBOX="" AGENT="" FRONTEND="" OUT="" BEACON="" NEXT_BUILD=1
while [ $# -gt 0 ]; do
  case "$1" in
    --selftest) exec $PY "$here/telemetry_egress.py" --selftest ;;
    --sandbox) SANDBOX="$2"; shift 2 ;;
    --agent) AGENT="$2"; shift 2 ;;
    --frontend) FRONTEND="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    --beacon) BEACON="$2"; shift 2 ;;
    --no-next-build) NEXT_BUILD=0; shift ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
[ -n "$SANDBOX" ] || { echo "--sandbox IMAGE is required" >&2; exit 2; }
[ -z "$BEACON" ] || [ "$BEACON" = dotnet ] || { echo "--beacon supports: dotnet" >&2; exit 2; }
OUT="${OUT:-$(mktemp -d)}"; mkdir -p "$OUT"
cap="egress-capture-$$"
started=("$cap")
cleanup() { docker rm -f "${started[@]}" >/dev/null 2>&1 || true; }
trap cleanup EXIT

docker run -d --name "$cap" "$CAPTURE_IMAGE" sleep 7200 >/dev/null
docker exec "$cap" apk add --no-cache tcpdump >/dev/null   # before the capture starts: not in the trace
docker exec -d "$cap" tcpdump -i eth0 -n -U -w /tmp/cap.pcap \
  'udp port 53 or tcp port 53 or (tcp[tcpflags] & tcp-syn != 0 and tcp[tcpflags] & tcp-ack == 0) or udp port 443'
sleep 2

# One line per command; a failing command is recorded, never fatal (a missing tool is not a beacon).
read -r -d '' commands <<'EOF' || true
run() { echo "== $*"; timeout 600 "$@" >/tmp/out.txt 2>&1; rc=$?; tail -n 3 /tmp/out.txt; echo "rc=$rc"; }
have() { command -v "$1" >/dev/null 2>&1 || { echo "== $1: absent from this image"; return 1; }; }
cd /tmp
if [ "${BEACON:-}" = dotnet ]; then
  run env -u DOTNET_CLI_TELEMETRY_OPTOUT dotnet --info
  run env -u DOTNET_CLI_TELEMETRY_OPTOUT dotnet new console -o /tmp/beacon --force
fi
have dotnet && { run dotnet new console -o /tmp/c --force; run dotnet build /tmp/c -nologo; }
have npx && run npx --yes create-next-app@latest --help
if [ "${NEXT_BUILD:-1}" = 1 ] && have npm; then
  mkdir -p /tmp/nx/app && cd /tmp/nx
  printf '{"private":true,"scripts":{"build":"next build"}}\n' > package.json
  printf 'export default function Page(){return "ok"}\n' > app/page.js
  printf 'export default function RootLayout({children}){return <html><body>{children}</body></html>}\n' > app/layout.js
  run npm install --no-audit --no-fund next@16 react@19 react-dom@19
  run npm run build
  cd /tmp
fi
have ng && run ng version
have func && run func --version
have semgrep && run semgrep --version
have trivy && run trivy --version
have syft && run syft version
have claude && run claude --version
have copilot && run copilot --version
have gh && run gh --version
have mise && run mise --version
have pwsh && run pwsh -NoProfile -c exit
[ -x /opt/aidw/zap/zap.sh ] && JAVA_HOME=/opt/aidw/zap/jre run /opt/aidw/zap/zap.sh -cmd -silent -dir /tmp/zaphome -version
true
EOF

echo "sandbox: $SANDBOX ($(docker image inspect "$SANDBOX" --format '{{.Id}}'))" | tee "$OUT/run.log"
# npm_config_cache: a session mounts the per-owner cache volume at /opt/aidw/cache; a bare container
# has only the image's root-owned directory there.
docker run --rm --network "container:$cap" -e BEACON="$BEACON" -e NEXT_BUILD="$NEXT_BUILD" \
  -e npm_config_cache=/tmp/npm-cache --entrypoint bash "$SANDBOX" -lc "$commands" 2>&1 | tee -a "$OUT/run.log"

boot() {  # name image seconds env...: start, wait, stop -- no OTEL_* variable is passed
  local name="$1" image="$2" secs="$3"; shift 3
  echo "== boot $name: $image ($(docker image inspect "$image" --format '{{.Id}}'))" | tee -a "$OUT/run.log"
  started+=("$cap-$name")
  docker run -d --name "$cap-$name" --network "container:$cap" "$@" "$image" >/dev/null
  sleep "$secs"
  docker logs "$cap-$name" 2>&1 | tail -n 5 | tee -a "$OUT/run.log"
  docker rm -f "$cap-$name" >/dev/null
}
[ -z "$AGENT" ] || boot agent "$AGENT" 30 -e AIDW_AGENT_SHARED_SECRET=egress-capture -e HOME=/tmp
[ -z "$FRONTEND" ] || boot frontend "$FRONTEND" 20 -e AUTH_SECRET=egress-capture-secret-0123456789abcdef \
  -e AUTH_URL=http://localhost:3000 -e AUTH_GITHUB_ID=x -e AUTH_GITHUB_SECRET=x

sleep 2
docker exec "$cap" pkill -INT tcpdump || true
sleep 1
docker cp "$cap:/tmp/cap.pcap" "$OUT/capture.pcap" >/dev/null
docker exec "$cap" tcpdump -n -r /tmp/cap.pcap > "$OUT/capture.txt" 2>/dev/null
echo "trace: $OUT/capture.txt ($(wc -l < "$OUT/capture.txt") packets)"
$PY "$here/telemetry_egress.py" classify "$OUT/capture.txt" --json "$OUT/classification.json"
