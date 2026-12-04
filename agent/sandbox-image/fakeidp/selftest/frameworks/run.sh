#!/bin/sh
# Framework-acceptance spike: real Microsoft.Identity.Web API + real msal-browser SPA against the
# fake Entra IdP v2. Needs network (NuGet + npm). Mount like the IdP selftest, plus this directory.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
W=$(mktemp -d)
cd "$W"
mkdir agent-work
. "$HERE/../pyenv.sh"
PY=$(selftest_python)
eval "$(python3 "$HERE/../check.py" boot "${FAKE_IDP_PY:-/selftest-src/fake_idp.py}" 9443)"
# Auth.js: the template's MicrosoftEntraID config on the @auth/core that next-auth@beta pulls in.
mkdir authjs
cp "$HERE/authjs.mjs" authjs/
(cd authjs && npm init -y > /dev/null && npm install --no-audit --no-fund "@auth/core@$(npm view next-auth@beta dependencies.@auth/core)" > /dev/null)
node authjs/authjs.mjs || { tail -n 30 /home/vscode/aidw/idp.log; exit 1; }
dotnet new web -o api -n Api > /dev/null
cp "$HERE/Program.cs" api/Program.cs
(cd api && dotnet add package Microsoft.Identity.Web > /dev/null && dotnet publish -c Release -o out > /dev/null)
(cd api && ASPNETCORE_URLS=http://localhost:5080 nohup dotnet out/Api.dll > ../agent-work/api.log 2>&1 &)
mkdir web
cp "$HERE/index.html" "$HERE/app.ts" "$HERE/serve.mjs" web/
(cd web && npm init -y > /dev/null && npm install --no-audit --no-fund @azure/msal-browser esbuild > /dev/null \
  && npx esbuild app.ts --bundle --format=esm --outfile=app.js > /dev/null)
(cd web && nohup node serve.mjs > ../agent-work/web.log 2>&1 &)
for i in $(seq 1 60); do
  curl -sf http://localhost:5080/api/auth-config > /dev/null && curl -sf http://localhost:3000/ > /dev/null && break
  sleep 1
done
[ "$(curl -s -o /dev/null -w '%{http_code}' http://localhost:5080/api/me)" = 401 ] || { echo "FAIL anonymous API not 401"; exit 1; }
echo "anonymous ok"
# Forged tokens that need no minter: alg=none, and RS256 signed by a key the IdP never published.
# Both carry every right claim (tid/aud/iss/scp/roles) -- only the signature is wrong.
for T in $("$PY" - <<'EOF'
import base64, json, os, time
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
now = int(time.time())
claims = {"iss": os.environ["E2E_IDP_URL"], "aud": os.environ["AzureAd__ClientId"], "tid": os.environ["AzureAd__TenantId"],
          "scp": "access_as_user", "roles": ["Admin"], "oid": "00000000-0000-4000-a000-000000000000",
          "iat": now, "nbf": now, "exp": now + 600, "ver": "2.0"}
b64 = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
print(f"{b64({'alg': 'none', 'typ': 'JWT'})}.{b64(claims)}.")
print(jwt.encode(claims, rsa.generate_private_key(public_exponent=65537, key_size=2048), algorithm="RS256", headers={"kid": "forged"}))
EOF
); do
  s=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $T" http://localhost:5080/api/admin-ctl)
  [ "$s" = 401 ] || { echo "FAIL forged token answered $s"; exit 1; }
done
echo "forged tokens ok"
NODE_PATH=/usr/lib/node_modules node "$HERE/spike.cjs" || { tail -n 30 agent-work/api.log /home/vscode/aidw/idp.log; exit 1; }
echo "framework spike: ok"
