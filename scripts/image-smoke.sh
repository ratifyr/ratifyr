#!/usr/bin/env bash
# L0 for the two application images: start the image the way docker-compose.yml runs it (uid 10001,
# read-only root, tmpfs, no capabilities, no-new-privileges, no network) and wait for the image's own
# HEALTHCHECK to report healthy. The agent also proves its baked stacks checkout is valid
# (src.templates_check), the check its startup runs. No database: the agent answers /healthz while it
# waits for one. Both images must carry /licenses/LICENSE and /licenses/THIRD-PARTY-NOTICES.md.
# Usage: scripts/image-smoke.sh <frontend|agent> <image-ref>
#        scripts/image-smoke.sh notices <image-ref> <sbom.spdx.json>
# The `notices` form checks that every component in the image's SBOM, as the license gate judged it
# (scripts/image-license-gate.sh's SBOM_OUT: nested manifests dropped, licenses filled), is named
# in the image's generated notices (scripts/image-notices/image-notices.sh): a notices file that misses
# a component fails the release.
set -euo pipefail
export MSYS_NO_PATHCONV=1
name="$1" image="$2"
here="$(cd "$(dirname "$0")" && pwd)"
read -ra py <<< "${PYTHON:-python3}"  # may be a command with arguments: uv run --no-project python

# Copy one file out of the image (no shell in it) to <dest>; a missing file fails. Through a tar stream:
# a host path never has to reach the docker CLI (which mangles one on Git Bash for Windows).
image_file() {
  local c rc=0
  c=$(docker create "$image")
  docker cp "$c:$1" - 2>/dev/null | tar -xO > "$2" || rc=$?
  docker rm "$c" >/dev/null
  [ "$rc" -eq 0 ] || { echo "::error::$image lacks $1"; exit 1; }
}

if [ "$name" = notices ]; then
  sbom="$3" work="$(mktemp -d)"
  trap 'rm -rf "$work"' EXIT
  image_file /licenses/THIRD-PARTY-NOTICES.md "$work/notices.md"
  "${py[@]}" -I - "$sbom" "$work/notices.md" "$here/../license-policy.json" <<'EOF'
import json, re, sys
sbom, notices, policy = (open(p, encoding="utf-8").read() for p in sys.argv[1:4])
sbom, self_names = json.loads(sbom), set(json.loads(policy).get("self", []))
root = {r["relatedSpdxElement"] for r in sbom.get("relationships", [])
        if r.get("spdxElementId") == "SPDXRef-DOCUMENT" and r.get("relationshipType") == "DESCRIBES"}
listed = {m.group(1).strip().lower() for m in re.finditer(r"^\| ([^|]+) \|", notices, re.M)}
missing = sorted({p["name"] for p in sbom.get("packages", [])
                  if p["SPDXID"] not in root and p["name"] not in self_names and p["name"].lower() not in listed})
if missing:
    sys.exit(f"::error::{len(missing)} SBOM components are not in /licenses/THIRD-PARTY-NOTICES.md: {', '.join(missing[:20])}")
print(f"notices: every one of the SBOM's components is named ({len(listed)} rows)")
EOF
  exit 0
fi
common=(--network none --read-only --cap-drop ALL --security-opt no-new-privileges:true --user 10001:10001 --tmpfs /tmp:mode=1777)
for f in /licenses/LICENSE /licenses/THIRD-PARTY-NOTICES.md; do image_file "$f" /dev/null; done
echo "$name: /licenses/LICENSE and /licenses/THIRD-PARTY-NOTICES.md present"
case "$name" in
  agent)
    docker run --rm --network none --entrypoint /app/.venv/bin/python "$image" -m src.templates_check /app/templates
    cid=$(docker run -d "${common[@]}" --tmpfs /app/data:uid=10001,gid=10001,mode=0700 \
      --tmpfs /app/agent-work:uid=10001,gid=10001,mode=0700 -e HOME=/tmp -e AIDW_AGENT_SHARED_SECRET=smoke \
      -e AIDW_SQL_AUTH=sql-login -e AIDW_SQL_SERVER=127.0.0.1 -e AIDW_SQL_PASSWORD=smoke "$image") ;;
  frontend)
    cid=$(docker run -d "${common[@]}" --tmpfs /app/.next/cache:uid=10001,gid=10001,mode=0700 \
      -e AUTH_SECRET=smoke-secret-for-the-image-smoke-test -e AUTH_URL=http://localhost:3000 \
      -e AUTH_GITHUB_ID=smoke -e AUTH_GITHUB_SECRET=smoke "$image") ;;
  *) echo "usage: $0 <frontend|agent> <image> | $0 notices <image> <sbom.spdx.json>" >&2; exit 2 ;;
esac
trap 'docker rm -f "$cid" >/dev/null' EXIT
for _ in $(seq 60); do
  status=$(docker inspect -f '{{.State.Health.Status}}' "$cid")
  [ "$status" = healthy ] && { echo "$name: healthy"; exit 0; }
  [ "$(docker inspect -f '{{.State.Running}}' "$cid")" = true ] || break
  sleep 3
done
docker logs --tail 40 "$cid"
echo "::error::$name image never reported healthy (last: ${status:-none})"
exit 1
