#!/bin/sh
# Is an image digest revoked? SELF_HOSTING.md's upgrade step runs this before moving to a release.
#   sh scripts/check-revoked.sh <image-ref-or-digest> [...]
# Reads revoked.json from the badges branch, written and signed (cosign keyless, revoke.yml) when a
# release is withdrawn (SECURITY.md, "Incident and revocation"). With cosign on PATH the signature is
# verified first and a bad one fails; without it the list is still checked and a warning says so.
# Exit 1 when any given digest is listed. A digest is read from a ref (name@sha256:...) or taken as given.
set -eu
[ $# -gt 0 ] || { echo "usage: $0 <image-ref-or-digest> [...]" >&2; exit 2; }
base="${RATIFYR_REVOKED_URL:-https://raw.githubusercontent.com/ratifyr/ratifyr/badges}"
dir="$(mktemp -d)"
trap 'rm -rf "$dir"' EXIT
code=$(curl -sSL -o "$dir/revoked.json" -w '%{http_code}' "$base/revoked.json") || code=000
case "$code" in
  200) ;;
  404) echo "check-revoked: no revoked.json published at $base yet: nothing is revoked"; exit 0 ;;
  *) echo "check-revoked: could not read $base/revoked.json (HTTP $code); fix the network and run it again" >&2; exit 1 ;;
esac
if command -v cosign >/dev/null 2>&1; then
  curl -fsSL -o "$dir/revoked.json.bundle" "$base/revoked.json.bundle"
  cosign verify-blob --bundle "$dir/revoked.json.bundle" \
    --certificate-identity-regexp '^https://github.com/ratifyr/ratifyr/.github/workflows/revoke.yml@refs/heads/main$' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com "$dir/revoked.json" >/dev/null 2>&1 ||
    { echo "check-revoked: revoked.json's signature does not verify; do not upgrade until it does" >&2; exit 1; }
else
  echo "check-revoked: cosign is not installed, so revoked.json's signature was not verified" >&2
fi
status=0
for ref in "$@"; do
  case "$ref" in
    *sha256:*) digest="sha256:${ref##*sha256:}" ;;
    *) # a tag: the digest of the image pulled under it (docker compose pull ran first)
       repo_digest=$(docker image inspect -f '{{index .RepoDigests 0}}' "$ref" 2>/dev/null) ||
         { echo "check-revoked: $ref is not pulled; pull it first or pass its digest" >&2; exit 2; }
       digest="sha256:${repo_digest##*sha256:}" ;;
  esac
  if grep -q "\"$digest\"" "$dir/revoked.json"; then
    echo "REVOKED: $ref -- see revoked.json and the security advisory it names" >&2
    status=1
  else
    echo "ok: $ref is not revoked"
  fi
done
exit $status
