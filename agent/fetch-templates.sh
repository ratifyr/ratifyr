#!/bin/sh
# Fetches the ratifyr/stacks templates (stacks.json, the tech-stack documents and the convention
# files the pipeline copies into repositories) into DEST, default agent/templates -- the directory
# config.TEMPLATES_DIR names. The agent checks it at startup (src/templates_check.py) and refuses to
# start on a broken one.
#
# Pinned by sha in templates.lock.json: the templates define what the pipeline generates, and a
# release image builds only from pinned inputs. Overrides (env, or the agent Dockerfile's build args):
#   TEMPLATES_REPO  another URL or a local path to a clone. With TEMPLATES_REF unset, the lock's sha
#                   still applies (a mirror, or a sibling checkout before the public repo exists).
#   TEMPLATES_REF   a fork's own tag, branch or commit; its ref is then the pin and the lock's sha
#                   does not apply.
# DEST/resolved.txt records the repo, ref and commit that were fetched.
#
# Usage: fetch-templates.sh [DEST]
# Portable POSIX sh: it runs in the Docker build and in a contributor's shell alike.

set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
DEST="${1:-$SCRIPT_DIR/templates}"
LOCK="$SCRIPT_DIR/templates.lock.json"

die() {
  echo "fetch-templates: $*" >&2
  exit 1
}

lock_field() {
  # The lock keeps one key per line, so sed reads it without a JSON tool.
  sed -n "s/^[[:space:]]*\"$1\":[[:space:]]*\"\([^\"]*\)\".*/\1/p" "$LOCK"
}

lock_repo="$(lock_field repo)"
lock_ref="$(lock_field ref)"
lock_sha="$(lock_field sha)"
printf '%s\n' "$lock_sha" | grep -Eq '^[0-9a-f]{40}$' || die "$LOCK has no 40-hex sha"
repo="${TEMPLATES_REPO:-$lock_repo}"

# Never replace a directory this script did not write.
if [ -e "$DEST" ] && [ ! -f "$DEST/resolved.txt" ]; then
  die "refusing to replace $DEST: it holds no resolved.txt from an earlier fetch"
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
# core.autocrlf=false: the files are copied byte for byte into repositories, whatever this host's
# git line-ending setting is.
git clone --quiet -c core.autocrlf=false "$repo" "$WORK/stacks" || die "could not clone $repo"
if [ -n "${TEMPLATES_REF:-}" ]; then
  ref="$TEMPLATES_REF"
  git -C "$WORK/stacks" checkout --quiet --detach "$ref" || die "$repo has no ref $ref"
else
  ref="$lock_ref"
  git -C "$WORK/stacks" checkout --quiet --detach "$lock_sha" \
    || die "$repo has no commit $lock_sha (a fork sets TEMPLATES_REF to its own ref)"
fi
sha="$(git -C "$WORK/stacks" rev-parse HEAD)"
if [ -z "${TEMPLATES_REF:-}" ] && [ "$sha" != "$lock_sha" ]; then
  die "fetched $sha, the lock pins $lock_sha"
fi

rm -rf "$WORK/stacks/.git"
printf 'repo %s\nref %s\nsha %s\n' "$repo" "$ref" "$sha" > "$WORK/stacks/resolved.txt"
rm -rf "$DEST"
mkdir -p "$(dirname "$DEST")"
mv "$WORK/stacks" "$DEST"
echo "fetch-templates: $repo $ref ($sha) -> $DEST"
