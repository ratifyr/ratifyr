#!/usr/bin/env bash
# Commit the badge files in <dir> (shields.io endpoint JSON) to this repository's `badges` branch, at its
# root, where the README's badges read them; files it does not name stay as they are. ci.yml and
# release.yml both publish there, so a push that lost a race with the other fetches the branch again and
# retries. The `badges` ruleset admits pushes from GitHub Actions alone.
#
# Usage: publish-badges.sh <dir>     env: GH_TOKEN (contents: write), REPO (owner/name), MESSAGE (commit message)
# No badge files in <dir> (every job that writes one failed before it could): nothing to publish, exit 0.
set -euo pipefail

[ -d "$1" ] || { echo "no badges to publish"; exit 0; }
src="$(cd "$1" && pwd)"
if ! ls "$src"/*.json > /dev/null 2>&1; then echo "no badges to publish"; exit 0; fi
auth="AUTHORIZATION: basic $(printf 'x-access-token:%s' "$GH_TOKEN" | base64 -w0)"
site="$(mktemp -d)"
cd "$site"
git init -q
git remote add origin "https://github.com/${REPO}.git"
for attempt in 1 2 3; do
  if git -c "http.extraheader=$auth" fetch -q --depth 1 origin badges; then
    git checkout -q -f -B badges FETCH_HEAD
  else
    git checkout -q --orphan "badges-$attempt"
  fi
  cp "$src"/*.json .
  git add -A
  if git diff --cached --quiet; then echo "badges unchanged"; exit 0; fi
  git -c user.name="github-actions[bot]" -c user.email="41898282+github-actions[bot]@users.noreply.github.com" \
    commit -q -m "$MESSAGE"
  if git -c "http.extraheader=$auth" push -q origin HEAD:badges; then exit 0; fi
  echo "the badges branch moved under this push; retrying ($attempt of 3)"
  sleep $((attempt * 10))
done
exit 1
