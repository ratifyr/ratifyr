#!/bin/sh
# In-image selftest for the fake Entra IdP (server.js + agent/src/fake_idp.py). Boots it through the
# real fake_idp.start() (certs, config, TLS readiness), drives the SPA (PKCE, no secret) and web-app
# (secret) code flows, silent SSO, logout and a refresh with curl, then validates the tokens with
# PyJWT and jose. Then R1: a prober account signs in by oid, and the mint endpoint's tokens are
# diffed against its real ones, variant by variant, with every refusal and every place the mint
# secret must not be. The image is not modified: only the changed server.js shadows the baked one.
# Needs network once, for PyPI: the Python test clients go into a throwaway venv (pyenv.sh).
# From the repo root in Git Bash (fake_idp.py imports MINT_HEADER from its sibling probe_schema.py):
#   MSYS_NO_PATHCONV=1 docker run --rm \
#     -v "$(pwd -W)/agent/sandbox-image/fakeidp/server.js:/opt/aidw/fakeidp/server.js:ro" \
#     -v "$(pwd -W)/agent/sandbox-image/fakeidp/selftest:/selftest:ro" \
#     -v "$(pwd -W)/agent/src/fake_idp.py:/selftest-src/fake_idp.py:ro" \
#     -v "$(pwd -W)/agent/src/probe_schema.py:/selftest-src/probe_schema.py:ro" \
#     --entrypoint sh ratifyr-sandbox:latest /selftest/run.sh
# (the server.js mount is optional: without it the image's own copy runs).
set -eu
HERE=$(dirname "$0")
PORT=9443
W=$(mktemp -d)
cd "$W"
mkdir agent-work
trap 'rc=$?; [ $rc -eq 0 ] || { echo "--- IdP log ---"; tail -n 40 /home/vscode/aidw/idp.log 2>/dev/null; }; exit $rc' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

SRC=${FAKE_IDP_PY:-/selftest-src/fake_idp.py}
. "$HERE/pyenv.sh"
PY=$(selftest_python)
eval "$(python3 "$HERE/check.py" boot "$SRC" "$PORT")"
CA=$NODE_EXTRA_CA_CERTS TID=$AzureAd__TenantId CID=$AzureAd__ClientId ISS=$E2E_IDP_URL
B=https://localhost:$PORT
TOKEN=$B/$TID/oauth2/v2.0/token
REDIR=http://localhost:3000/cb
ORIGIN="Origin: http://localhost:3000"
c() { curl -sS --fail-with-body --cacert "$CA" "$@"; }
status() { curl -sS --cacert "$CA" -o /dev/null -w '%{http_code}' "$@"; }

# 1. Discovery advertises the Entra layout, with CORS for browser MSAL; /common metadata; instance discovery.
c -D disco.hdr -H "$ORIGIN" "$ISS/.well-known/openid-configuration" > disco.json
grep -qi '^access-control-allow-origin: http://localhost:3000' disco.hdr || fail "discovery has no CORS"
c "$B/common/v2.0/.well-known/openid-configuration" > common.json
c "$B/common/discovery/instance?api-version=1.1&authorization_endpoint=$B/$TID/oauth2/v2.0/authorize" > instance.json
python3 "$HERE/check.py" discovery disco.json common.json instance.json
echo "discovery ok"

# login JAR OID EXTRA_QUERY -> prints the code: authorize -> sign-in page -> POST oid -> resume -> callback
login() {
  loc=$(c -c "$1" -b "$1" -o /dev/null -w '%{redirect_url}' "$B/$TID/oauth2/v2.0/authorize?client_id=$CID&response_type=code&response_mode=query&redirect_uri=$REDIR&scope=openid%20profile%20offline_access%20api%3A%2F%2F$CID%2Faccess_as_user&state=st&nonce=nc$3")
  case $loc in "$B/interaction/"*) ;; *) fail "authorize did not go to the sign-in page: $loc" ;; esac
  page=$(c -b "$1" "$loc")
  case $page in *'data-testid="login-ada@example.test"'*) ;; *) fail "sign-in page lacks the persona button" ;; esac
  case $page in *aidw-probe*) fail "a prober account is on the sign-in page" ;; esac
  resume=$(c -c "$1" -b "$1" -o /dev/null -w '%{redirect_url}' --data-urlencode "oid=$2" "$loc")
  case $resume in "$B/$TID/oauth2/v2.0/authorize/"*) ;; *) fail "sign-in POST did not resume (interaction cookie?): $resume" ;; esac
  cb=$(c -c "$1" -b "$1" -o /dev/null -w '%{redirect_url}' "$resume")
  python3 -c 'import sys, urllib.parse as p; q = p.parse_qs(p.urlparse(sys.argv[1]).query); assert q.get("state") == ["st"], sys.argv[1]; print(q["code"][0])' "$cb"
}

# 2. SPA: PKCE, Origin header, no secret.
VER=$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')
CHAL=$(printf %s "$VER" | openssl dgst -sha256 -binary | basenc --base64url | tr -d '=')
CODE=$(login spa.jar "$OID_ADA" "&prompt=select_account&code_challenge=$CHAL&code_challenge_method=S256")
SPA="-d grant_type=authorization_code -d client_id=$CID -d code=$CODE -d redirect_uri=$REDIR"
# Negatives first: both are refused before the code is looked up, so it stays redeemable.
[ "$(status $SPA -d code_verifier=$VER "$TOKEN")" = 401 ] || fail "secretless redemption without Origin accepted"
[ "$(status -H "$ORIGIN" $SPA "$TOKEN")" = 400 ] || fail "SPA redemption without PKCE accepted"
c -D spa.hdr -H "$ORIGIN" $SPA -d code_verifier=$VER "$TOKEN" > spa.json
grep -qi '^access-control-allow-origin: http://localhost:3000' spa.hdr || fail "token endpoint has no CORS"
"$PY" "$HERE/check.py" tokens spa.json "$OID_ADA" Admin
# Silent SSO (MSAL iframe renewal): same IdP session + prompt=none -> straight back with a code.
cb=$(c -b spa.jar -o /dev/null -w '%{redirect_url}' "$B/$TID/oauth2/v2.0/authorize?client_id=$CID&response_type=code&redirect_uri=$REDIR&scope=openid&prompt=none&code_challenge=$CHAL&code_challenge_method=S256")
case $cb in "$REDIR?code="*) ;; *) fail "prompt=none did not return a code: $cb" ;; esac
echo "silent ok"
# Logout (MSAL logoutRedirect / Identity.Web SignOut): no confirmation stop, back to the app, session gone.
page=$(c -b spa.jar -c spa.jar "$B/$TID/oauth2/v2.0/logout?client_id=$CID&post_logout_redirect_uri=http://localhost:3000/signed-out&state=lo")
case $page in *"action=\"$B/$TID/oauth2/v2.0/logout/confirm\""*'name="logout" value="yes"'*) ;; *) fail "logout page does not auto-confirm" ;; esac
xsrf=$(printf %s "$page" | sed -n 's/.*name="xsrf" value="\([0-9a-f]*\)".*/\1/p')
out=$(c -b spa.jar -c spa.jar -o /dev/null -w '%{redirect_url}' -d "xsrf=$xsrf" -d logout=yes "$B/$TID/oauth2/v2.0/logout/confirm")
[ "$out" = "http://localhost:3000/signed-out?state=lo" ] || fail "logout did not return to the app: $out"
gone=$(c -b spa.jar -o /dev/null -w '%{redirect_url}' "$B/$TID/oauth2/v2.0/authorize?client_id=$CID&response_type=code&redirect_uri=$REDIR&scope=openid&prompt=none")
case $gone in "$REDIR?error=login_required"*) ;; *) fail "IdP session survived logout: $gone" ;; esac
echo "logout ok"

# 3. Web app: client secret, no PKCE, a role-less persona; then a refresh with Basic auth that asks
#    for offline_access again, as MSAL does.
CODE=$(login web.jar "$OID_NORA" "")
WEB="-d grant_type=authorization_code -d client_id=$CID -d code=$CODE -d redirect_uri=$REDIR"
[ "$(status $WEB -d client_secret=wrong "$TOKEN")" = 401 ] || fail "wrong secret accepted"
c $WEB --data-urlencode "client_secret=$AzureAd__ClientSecret" "$TOKEN" > web.json
"$PY" "$HERE/check.py" tokens web.json "$OID_NORA" ""
RT=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["refresh_token"])' web.json)
c -u "$CID:$AzureAd__ClientSecret" -d grant_type=refresh_token --data-urlencode "refresh_token=$RT" \
  --data-urlencode "scope=openid profile offline_access api://$CID/access_as_user" "$TOKEN" > refresh.json
"$PY" "$HERE/check.py" tokens refresh.json "$OID_NORA" ""

# 4. R1: aidw-probe-all signs in through the form by its oid (it has no button), the real tokens it
#    gets are the baseline, and check.py drives the mint endpoint against them.
CODE=$(login all.jar "$OID_PROBE_ALL" "")
c -d grant_type=authorization_code -d client_id=$CID -d code=$CODE -d redirect_uri=$REDIR \
  --data-urlencode "client_secret=$AzureAd__ClientSecret" "$TOKEN" > all.json
"$PY" "$HERE/check.py" tokens all.json "$OID_PROBE_ALL" Admin,Auditor
"$PY" "$HERE/check.py" mint all.json "$SRC"

# 5. jose validates against the JWKS with issuer + audience pinned (bundled jose 5 if npm is offline),
#    the minted `valid` token included.
J=$(mktemp -d)
cp "$HERE/check.mjs" "$J/"
(cd "$J" && npm install --no-audit --no-fund --silent jose > /dev/null 2>&1) || ln -s /opt/aidw/fakeidp/node_modules "$J/node_modules"
node "$J/check.mjs" spa.json web.json refresh.json all.json minted.json
echo "fake IdP selftest: ok"
