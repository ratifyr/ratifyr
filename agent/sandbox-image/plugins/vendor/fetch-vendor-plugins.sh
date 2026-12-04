#!/bin/sh
# Fetches every vendored 3rd-party skill pack listed in vendor-lock.json at its LATEST upstream
# commit (default branch HEAD -- user directive 2026-10-05: every image build gets the latest
# packs), applies the curation vendor-lock.json documents (stripped files, patched paths, extra
# license files), and writes the result to plugins/vendor/<source-slug>/<name>/.
#
# Because nothing is pinned, upstream can change under us on any build. Every assumption this
# curation makes is therefore CHECKED after it runs, and a broken one fails the build loudly
# instead of shipping a silently different plugin (see "Guards" at the bottom). The commit each
# pack was actually built from is written to <dest-root>/resolved.txt, so every image records
# exactly what it contains.
#
# Break-glass pin: VENDOR_REFS="name=sha,name=sha" (env, or the Dockerfile's VENDOR_REFS build
# arg) checks a named pack out at that commit instead of HEAD -- e.g. VENDOR_REFS=caveman=0993277.
#
# Run at Docker BUILD time (agent/sandbox-image/Dockerfile), never at session runtime: a live
# sandbox session must stay network-independent (it runs untrusted repos). Also run locally once
# (`sh fetch-vendor-plugins.sh` from this directory) before `/plugin marketplace add` -- see this
# directory's README section on dogfooding.
#
# Usage: fetch-vendor-plugins.sh [dest-root]
#   dest-root defaults to this script's own directory (local/dev use). The Dockerfile passes
#   /opt/ai-dev-workflow-plugins/vendor explicitly. wrappers/ (authored, not fetched) is always
#   read from THIS script's own directory regardless of dest-root.
#
# Portable POSIX sh (no bash-isms): the Dockerfile's RUN blocks use `/bin/sh`, and this script
# needs to run identically there and in a contributor's local shell.

set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
DEST_ROOT="${1:-$SCRIPT_DIR}"
mkdir -p "$DEST_ROOT"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
RESOLVED="$DEST_ROOT/resolved.txt"
: > "$RESOLVED"

die() {
  echo "fetch-vendor-plugins: $*" >&2
  exit 1
}

ref_for() {
  # ref_for <pack-name> -> the VENDOR_REFS pin for that pack, or nothing
  printf '%s\n' "${VENDOR_REFS:-}" | tr ',' '\n' | sed -n "s/^$1=//p" | head -n 1
}

clone_latest() {
  # clone_latest <pack-name> <url> <dest-clone-dir>
  ref="$(ref_for "$1")"
  if [ -n "$ref" ]; then
    git clone --quiet "$2" "$WORK/$3"
    git -C "$WORK/$3" checkout --quiet "$ref"
  else
    git clone --quiet --depth 1 "$2" "$WORK/$3"
  fi
  echo "$1 $2 $(git -C "$WORK/$3" rev-parse HEAD)" >> "$RESOLVED"
}

strip_paths() {
  # strip_paths <root> <relative-path>...   (each path is recorded for that root's MODIFICATIONS.md)
  root="$1"
  shift
  mkdir -p "$WORK/mods"
  for p in "$@"; do
    rm -rf "${root:?}/${p:?}"
    printf '%s\n' "$p" >> "$WORK/mods/$(printf '%s' "$root" | tr '/' '_')"
  done
}

lock_field() {
  # lock_field <pack-name> <field> -> that field of the pack's vendor-lock.json entry. The lock keeps
  # one key per line and each entry's license fields right after its "name", so awk reads it (POSIX,
  # no JSON tool needed in a contributor's shell).
  awk -v name="$1" -v field="$2" '
    $0 ~ "\"name\": \"" name "\"" { inside = 1; next }
    inside && $0 ~ "\"name\": " { exit }
    inside && $0 ~ "\"" field "\": " { sub(/^[^:]*: *"/, ""); sub(/",? *$/, ""); print; exit }
  ' "$SCRIPT_DIR/vendor-lock.json"
}

assert_license() {
  # assert_license <pack-name> <license-file-as-fetched>: the file must hash to the lock's
  # license_sha256 -- an upstream license change stops the build until someone re-reviews it.
  want="$(lock_field "$1" license_sha256)"
  [ -n "$want" ] || die "$1: vendor-lock.json has no license_sha256"
  got="$(sha256sum "$2" | cut -d' ' -f1)"
  [ "$got" = "$want" ] || die "$1: upstream license file changed (sha256 $got; vendor-lock.json says $want). Re-review the license ($(lock_field "$1" license)), then update license/license_sha256 in vendor-lock.json."
}

note_modifications() {
  # note_modifications <pack-root> <pack-name> <clone-dir> <what-was-done>: MODIFICATIONS.md at the
  # pack root (Apache-2.0 4(b), and plain honesty for the MIT packs): upstream, commit, date, what
  # this curation selected or changed, and every path strip_paths removed.
  {
    echo "# Modifications"
    echo
    echo "This directory is a modified copy of $(git -C "$WORK/$3" remote get-url origin) at commit"
    echo "$(git -C "$WORK/$3" rev-parse HEAD), made on $(date -u +%Y-%m-%d) by ratifyr's"
    echo "agent/sandbox-image/plugins/vendor/fetch-vendor-plugins.sh (vendor-lock.json entry \"$2\")."
    echo "The upstream license ($(lock_field "$2" license)) is in this directory."
    echo
    echo "Changes: $4"
    mods="$WORK/mods/$(printf '%s' "$1" | tr '/' '_')"
    if [ -s "$mods" ]; then
      echo
      echo "Removed paths:"
      echo
      sed 's/^/- /' "$mods"
    fi
  } > "$1/MODIFICATIONS.md"
}

write_wrapper() {
  # write_wrapper <wrapper-json-source> <dest-plugin-root>
  mkdir -p "$2/.claude-plugin"
  cp "$1" "$2/.claude-plugin/plugin.json"
}

install_plugin() {
  # install_plugin <clone-dir> <source-path-within-clone> <dest-path-under-plugins/vendor>
  # dest is the path the copy LANDS AT (not a parent to nest under) -- cp -r's own "dest becomes
  # a copy of src" semantics. A source path upstream moved or renamed fails here (set -e).
  clone_dir="$1"
  src_path="$2"
  dest="$DEST_ROOT/$3"
  rm -rf "$dest"
  mkdir -p "$(dirname "$dest")"
  cp -r "$WORK/$clone_dir/$src_path" "$dest"
}

# Plugin HOOKS ship as-is (user directive 2026-10-05) -- caveman, ponytail and impeccable keep their
# own SessionStart/UserPromptSubmit/PostToolUse/Stop hooks. Each reads its mode from an env var the
# server sets per turn (claude_chat_model._plugin_hook_env_prefix: what is on where, plus the
# AIDW_PLUGIN_HOOKS_OFF kill switch). The one exception is superpowers' SessionStart hook, below.

echo "== ponytail (skills + its own plugin.json and hooks) =="
clone_latest ponytail https://github.com/dietrichgebert/ponytail.git ponytail-src
PT="$DEST_ROOT/dietrichgebert-ponytail/ponytail"
install_plugin ponytail-src skills dietrichgebert-ponytail/ponytail/skills
install_plugin ponytail-src hooks dietrichgebert-ponytail/ponytail/hooks
install_plugin ponytail-src .claude-plugin dietrichgebert-ponytail/ponytail/.claude-plugin
assert_license ponytail "$WORK/ponytail-src/LICENSE"
cp "$WORK/ponytail-src/LICENSE" "$PT/LICENSE"
note_modifications "$PT" ponytail ponytail-src "only skills/, hooks/ and .claude-plugin/ are copied; files are unchanged."

echo "== caveman (the caveman skill + its hooks; Apache-2.0 since 3.0.0, LICENSE-MIT must travel with the formerly-MIT skill) =="
clone_latest caveman https://github.com/JuliusBrussee/caveman.git caveman-src
CM="$DEST_ROOT/juliusbrussee-caveman/caveman"
install_plugin caveman-src skills/caveman juliusbrussee-caveman/caveman/skills/caveman
install_plugin caveman-src src/hooks juliusbrussee-caveman/caveman/src/hooks
install_plugin caveman-src .claude-plugin/plugin.json juliusbrussee-caveman/caveman/.claude-plugin/plugin.json
assert_license caveman "$WORK/caveman-src/LICENSE"
for f in LICENSE LICENSE-MIT NOTICE; do
  cp "$WORK/caveman-src/$f" "$CM/$f"
done
note_modifications "$CM" caveman caveman-src "only skills/caveman, src/hooks and .claude-plugin/plugin.json are copied; files are unchanged."

echo "== security-review (one skill among many in a shared collection repo) =="
clone_latest security-review https://github.com/github/awesome-copilot.git awesome-copilot-src
install_plugin awesome-copilot-src skills/security-review github-awesome-copilot/security-review/skills/security-review
assert_license security-review "$WORK/awesome-copilot-src/LICENSE"
cp "$WORK/awesome-copilot-src/LICENSE" "$DEST_ROOT/github-awesome-copilot/security-review/LICENSE"
write_wrapper "$SCRIPT_DIR/wrappers/github-awesome-copilot/plugin.json" "$DEST_ROOT/github-awesome-copilot/security-review"
note_modifications "$DEST_ROOT/github-awesome-copilot/security-review" security-review awesome-copilot-src "only skills/security-review is copied, unchanged; .claude-plugin/plugin.json is ratifyr's own wrapper."

echo "== superpowers (ships its own .claude-plugin/{plugin,marketplace}.json -- no wrapper needed) =="
# Its hooks/ (a SessionStart hook injecting the using-superpowers mandate) are deliberately not
# copied: that mandate is exactly what config.COPILOT_DISABLED_SKILLS switches off -- observed live,
# ac-to-tests spent a whole turn on skill calls and wrote zero tests with it reachable.
clone_latest superpowers https://github.com/obra/superpowers.git superpowers-src
install_plugin superpowers-src skills obra-superpowers/superpowers/skills
mkdir -p "$DEST_ROOT/obra-superpowers/superpowers/.claude-plugin"
cp "$WORK/superpowers-src/.claude-plugin/plugin.json" "$WORK/superpowers-src/.claude-plugin/marketplace.json" \
  "$DEST_ROOT/obra-superpowers/superpowers/.claude-plugin/"
assert_license superpowers "$WORK/superpowers-src/LICENSE"
cp "$WORK/superpowers-src/LICENSE" "$DEST_ROOT/obra-superpowers/superpowers/LICENSE"
note_modifications "$DEST_ROOT/obra-superpowers/superpowers" superpowers superpowers-src "only skills/ and .claude-plugin/{plugin,marketplace}.json are copied; files are unchanged (hooks/ is not copied)."

echo "== impeccable (Apache-2.0 -- LICENSE+NOTICE copied for attribution; interactive/live features stripped) =="
clone_latest impeccable https://github.com/pbakaus/impeccable.git impeccable-src
install_plugin impeccable-src plugin pbakaus-impeccable/impeccable
IMP="$DEST_ROOT/pbakaus-impeccable/impeccable"
IMP_SKILL_IN_IMAGE=/opt/ai-dev-workflow-plugins/vendor/pbakaus-impeccable/impeccable/skills/impeccable
assert_license impeccable "$WORK/impeccable-src/LICENSE"
cp "$WORK/impeccable-src/LICENSE" "$IMP/LICENSE"
cp "$WORK/impeccable-src/NOTICE.md" "$IMP/NOTICE.md"
# Its hooks/ (the design detector after UI edits + a Stop deep pass) ship. Stripped as
# interactive/unvalidated in a headless pipeline (see vendor-lock.json's notes): the .grok-plugin
# (other-platform) directory, the impeccable-* subagents, the `/impeccable hooks` admin command
# (reference/hooks.md -- it writes hook configs into the customer's repo), and the whole "live"
# visual-iteration feature. Paths upstream has since removed are no-ops.
strip_paths "$IMP" \
  .grok-plugin \
  agents \
  skills/impeccable/reference/hooks.md \
  skills/impeccable/reference/live.md \
  skills/impeccable/reference/live-setup.md \
  skills/impeccable/scripts/live.mjs \
  skills/impeccable/scripts/live-accept.mjs \
  skills/impeccable/scripts/live-browser.js \
  skills/impeccable/scripts/live-browser-dom.js \
  skills/impeccable/scripts/live-browser-ignores.js \
  skills/impeccable/scripts/live-browser-session.js \
  skills/impeccable/scripts/live-commit-manual-edits.mjs \
  skills/impeccable/scripts/live-complete.mjs \
  skills/impeccable/scripts/live-copy-edit-agent.mjs \
  skills/impeccable/scripts/live-discard-manual-edits.mjs \
  skills/impeccable/scripts/live-inject.mjs \
  skills/impeccable/scripts/live-insert.mjs \
  skills/impeccable/scripts/live-manual-edit-evidence.mjs \
  skills/impeccable/scripts/live-poll.mjs \
  skills/impeccable/scripts/live-resume.mjs \
  skills/impeccable/scripts/live-server.mjs \
  skills/impeccable/scripts/live-status.mjs \
  skills/impeccable/scripts/live-target.mjs \
  skills/impeccable/scripts/live-wrap.mjs \
  skills/impeccable/scripts/live
# The skill names its own scripts through a skill-directory placeholder (`${CLAUDE_SKILL_DIR}` in
# SKILL.md, `<skill-base-dir>` in reference/*.md; older releases used a `.claude/skills/impeccable`
# fallback). Copilot CLI does not resolve a skill's base directory the way Claude Code does, so
# every form is rewritten to where this image actually puts the skill.
find "$IMP/skills/impeccable" -name '*.md' -exec sed -i \
  -e "s|\${CLAUDE_SKILL_DIR}|$IMP_SKILL_IN_IMAGE|g" \
  -e "s|<skill-base-dir>|$IMP_SKILL_IN_IMAGE|g" \
  -e "s|\.claude/skills/impeccable|$IMP_SKILL_IN_IMAGE|g" {} +
# SKILL.md's argument-hint token, table row, and paragraph for the just-stripped `live` command and
# `hooks` sub-command must not point at files that no longer exist. A pattern upstream has since
# reworded away is a no-op (the feature text is gone either way).
sed -i \
  -e 's/extract|live\]/extract]/' \
  -e '/^| `live` | Iterate |.*reference\/live\.md.*$/d' \
  -e '/^\*\*Hooks:\*\* `\/impeccable hooks /d' \
  "$IMP/skills/impeccable/SKILL.md"
note_modifications "$IMP" impeccable impeccable-src "plugin/ is copied; the skill-directory placeholders in skills/impeccable/**/*.md are rewritten to the image path; SKILL.md loses its argument-hint token, table row and paragraph for the removed live and hooks features; agents' model: lines become model: inherit."

echo "== anthropics/claude-plugins-official (frontend-design, code-review, code-simplifier) =="
# security-guidance deliberately NOT fetched: it is hooks-ONLY, its SessionStart hook pip-installs
# claude-agent-sdk at session runtime (network -- a live sandbox session must stay
# network-independent). plugin-dev/skill-creator/claude-code-setup and every MCP-server plugin
# skipped too -- see vendor-lock.json's "skipped" array for each rationale.
clone_latest claude-plugins-official https://github.com/anthropics/claude-plugins-official.git cpo-src
install_plugin cpo-src plugins/frontend-design anthropics-claude-plugins-official/frontend-design
install_plugin cpo-src plugins/code-review anthropics-claude-plugins-official/code-review
install_plugin cpo-src plugins/code-simplifier anthropics-claude-plugins-official/code-simplifier
for p in frontend-design code-review code-simplifier; do
  assert_license "$p" "$WORK/cpo-src/plugins/$p/LICENSE"
  note_modifications "$DEST_ROOT/anthropics-claude-plugins-official/$p" "$p" cpo-src "plugins/$p is copied; files are unchanged except agents' model: lines, which become model: inherit."
done

echo "== mattpocock/skills (7 skills of a larger collection -- MIT) =="
# Requested set: grill-me, grill-with-docs, diagnosing-bugs, improve-codebase-architecture -- plus
# the three support skills those four call via the Skill tool: grilling, domain-modeling,
# codebase-design. Each skill ships an agents/openai.yaml (other-platform packaging) -- stripped.
clone_latest mattpocock-skills https://github.com/mattpocock/skills.git mattpocock-src
MPS="$DEST_ROOT/mattpocock-skills/mattpocock-skills"
install_plugin mattpocock-src skills/productivity/grill-me mattpocock-skills/mattpocock-skills/skills/grill-me
install_plugin mattpocock-src skills/productivity/grilling mattpocock-skills/mattpocock-skills/skills/grilling
install_plugin mattpocock-src skills/engineering/grill-with-docs mattpocock-skills/mattpocock-skills/skills/grill-with-docs
install_plugin mattpocock-src skills/engineering/diagnosing-bugs mattpocock-skills/mattpocock-skills/skills/diagnosing-bugs
install_plugin mattpocock-src skills/engineering/improve-codebase-architecture mattpocock-skills/mattpocock-skills/skills/improve-codebase-architecture
install_plugin mattpocock-src skills/engineering/domain-modeling mattpocock-skills/mattpocock-skills/skills/domain-modeling
install_plugin mattpocock-src skills/engineering/codebase-design mattpocock-skills/mattpocock-skills/skills/codebase-design
assert_license mattpocock-skills "$WORK/mattpocock-src/LICENSE"
cp "$WORK/mattpocock-src/LICENSE" "$MPS/LICENSE"
write_wrapper "$SCRIPT_DIR/wrappers/mattpocock-skills/plugin.json" "$MPS"
strip_paths "$MPS" \
  skills/grill-me/agents \
  skills/grilling/agents \
  skills/grill-with-docs/agents \
  skills/diagnosing-bugs/agents \
  skills/improve-codebase-architecture/agents \
  skills/domain-modeling/agents \
  skills/codebase-design/agents
# Upstream marks the user-invoked skills `disable-model-invocation: true` -- correct for a human
# driving a chat, fatal here: this pipeline's sessions ARE the model, headless, so a skill the
# model cannot invoke via its Skill tool is unreachable. grill-me is REQUIRED at specification.
for s in grill-me grill-with-docs improve-codebase-architecture; do
  sed -i 's/^disable-model-invocation:[[:space:]]*true[[:space:]]*$/disable-model-invocation: false/' "$MPS/skills/$s/SKILL.md"
done
note_modifications "$MPS" mattpocock-skills mattpocock-src "7 skills are copied; grill-me, grill-with-docs and improve-codebase-architecture get disable-model-invocation: false; .claude-plugin/plugin.json is ratifyr's own wrapper."

# ── Guards: every curation assumption above, checked against what upstream actually shipped ────
echo "== guards =="

# No vendored subagent pins its own model: an agent's `model:` frontmatter overrides the stage's
# model -- code-simplifier shipped `model: opus`, running Opus on every remediation lap despite
# the product's no-Opus roster (model_config.py). Every vendored agent inherits the stage's model.
for agent_md in "$DEST_ROOT"/*/*/agents/*.md; do
  [ -f "$agent_md" ] || continue
  awk 'NR==1 && /^---[[:space:]]*$/ {fm=1; print; next}
       fm && /^---[[:space:]]*$/ {fm=0}
       fm && /^model:/ {print "model: inherit"; next}
       {print}' "$agent_md" > "$agent_md.tmp"
  mv "$agent_md.tmp" "$agent_md"
done

check_plugin() {
  # check_plugin <plugin-root-under-dest> <expected-plugin-name>
  root="$DEST_ROOT/$1"
  manifest="$root/.claude-plugin/plugin.json"
  [ -f "$manifest" ] || die "$1: no .claude-plugin/plugin.json"
  grep -q "\"name\"[[:space:]]*:[[:space:]]*\"$2\"" "$manifest" \
    || die "$1: plugin.json name is no longer \"$2\" -- every skill name the pipeline references would move"
  # MCP servers need network/auth (sessions are network-independent); LSP servers, a plugin
  # settings.json/agent override, user config, dependencies, or defaultEnabled:false all change
  # what a session runs or whether the plugin loads at all -- none has been validated here.
  find "$root" -name .mcp.json -exec rm -f {} +
  if grep -qE '"(mcpServers|lspServers|settings|defaultEnabled|userConfig|dependencies)"' "$manifest"; then
    die "$1: plugin.json declares a capability this image has not validated: $(grep -oE '"(mcpServers|lspServers|settings|defaultEnabled|userConfig|dependencies)"' "$manifest" | tr '\n' ' ')"
  fi
  # Only the entry kinds this pipeline knows how to run. A plugin-root bin/ is prepended to the
  # Bash tool's PATH, .lsp.json/settings.json spawn or reconfigure things -- all fail here.
  for entry in "$root"/* "$root"/.[!.]*; do
    [ -e "$entry" ] || continue
    case "$(basename "$entry")" in
      .claude-plugin|.github|skills|commands|agents|hooks|src|LICENSE*|NOTICE*|README.md|MODIFICATIONS.md) ;;
      *) die "$1: unexpected plugin-root entry '$(basename "$entry")' -- review it, then allowlist or strip it" ;;
    esac
  done
}

check_plugin dietrichgebert-ponytail/ponytail ponytail
check_plugin juliusbrussee-caveman/caveman caveman
check_plugin github-awesome-copilot/security-review security-review
check_plugin obra-superpowers/superpowers superpowers
check_plugin pbakaus-impeccable/impeccable impeccable
check_plugin anthropics-claude-plugins-official/frontend-design frontend-design
check_plugin anthropics-claude-plugins-official/code-review code-review
check_plugin anthropics-claude-plugins-official/code-simplifier code-simplifier
check_plugin mattpocock-skills/mattpocock-skills mattpocock-skills

require() {
  # require <path-under-dest>... -- every vendored skill/command/agent the pipeline names. Keep in
  # sync with config.REQUIRED_SKILLS_BY_STAGE and the skills prompts mandate (agent/src/prompts).
  for p in "$@"; do
    [ -e "$DEST_ROOT/$p" ] || die "required '$p' is missing -- upstream renamed or removed it"
  done
}
SP=obra-superpowers/superpowers/skills
require \
  $SP/brainstorming/SKILL.md $SP/writing-plans/SKILL.md $SP/test-driven-development/SKILL.md \
  $SP/executing-plans/SKILL.md $SP/requesting-code-review/SKILL.md \
  $SP/verification-before-completion/SKILL.md $SP/receiving-code-review/SKILL.md \
  $SP/finishing-a-development-branch/SKILL.md $SP/systematic-debugging/SKILL.md \
  $SP/subagent-driven-development/SKILL.md $SP/dispatching-parallel-agents/SKILL.md \
  dietrichgebert-ponytail/ponytail/skills/ponytail/SKILL.md \
  juliusbrussee-caveman/caveman/skills/caveman/SKILL.md \
  github-awesome-copilot/security-review/skills/security-review/SKILL.md \
  pbakaus-impeccable/impeccable/skills/impeccable/SKILL.md \
  pbakaus-impeccable/impeccable/skills/impeccable/scripts/impeccable \
  anthropics-claude-plugins-official/frontend-design/skills/frontend-design/SKILL.md \
  anthropics-claude-plugins-official/code-review/commands/code-review.md \
  anthropics-claude-plugins-official/code-simplifier/agents/code-simplifier.md \
  mattpocock-skills/mattpocock-skills/skills/grill-me/SKILL.md \
  mattpocock-skills/mattpocock-skills/skills/grill-with-docs/SKILL.md \
  mattpocock-skills/mattpocock-skills/skills/diagnosing-bugs/SKILL.md \
  mattpocock-skills/mattpocock-skills/skills/improve-codebase-architecture/SKILL.md \
  juliusbrussee-caveman/caveman/src/hooks/caveman-activate.js \
  juliusbrussee-caveman/caveman/src/hooks/caveman-mode-tracker.js \
  dietrichgebert-ponytail/ponytail/hooks/ponytail-activate.js \
  pbakaus-impeccable/impeccable/hooks/hooks.json
# Each shipped hook set is the one the plugin's own manifest wires up, and it still honors the env
# var the server sets per turn -- a renamed knob would leave the hook stuck at its own default.
grep -q '"hooks"' "$CM/.claude-plugin/plugin.json" || die "caveman's plugin.json no longer declares its hooks"
grep -q '"hooks"' "$PT/.claude-plugin/plugin.json" || die "ponytail's plugin.json no longer declares its hooks"
grep -rq CAVEMAN_DEFAULT_MODE "$CM/src/hooks" || die "caveman's hooks no longer read CAVEMAN_DEFAULT_MODE"
grep -rq PONYTAIL_DEFAULT_MODE "$PT/hooks" || die "ponytail's hooks no longer read PONYTAIL_DEFAULT_MODE"

# Patch postconditions -- a patch that silently stopped matching is a broken image, not a no-op.
for s in grill-me grill-with-docs improve-codebase-architecture; do
  ! grep -q '^disable-model-invocation:[[:space:]]*true' "$MPS/skills/$s/SKILL.md" \
    || die "mattpocock $s is still disable-model-invocation: true -- the model could never invoke it"
done
! grep -rqE '\$\{CLAUDE_SKILL_DIR\}|<skill-base-dir>|\.claude/skills/impeccable' "$IMP/skills/impeccable" --include='*.md' \
  || die "impeccable still names its scripts through an unresolved skill-dir placeholder"
for agent_md in "$DEST_ROOT"/*/*/agents/*.md; do
  [ -f "$agent_md" ] || continue
  awk 'NR==1 && /^---/ {fm=1; next} fm && /^---/ {exit} fm && /^model:/ && $2 != "inherit" {bad=1} END {exit bad}' "$agent_md" \
    || die "$agent_md still pins a model"
done

echo "All vendored plugins fetched, curated, and checked under $DEST_ROOT"
cat "$RESOLVED"
