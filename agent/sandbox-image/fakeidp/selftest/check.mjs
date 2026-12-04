// jose (what Node APIs and Auth.js validate with) accepts the fake's access tokens with issuer and
// audience pinned, fetching discovery + JWKS over TLS trusted only via NODE_EXTRA_CA_CERTS.
import { readFileSync } from "node:fs";
import { createRemoteJWKSet, jwtVerify } from "jose";

const issuer = process.env.E2E_IDP_URL;
const audience = process.env.AzureAd__ClientId;
const { jwks_uri: jwksUri } = await (await fetch(`${issuer}/.well-known/openid-configuration`)).json();
const jwks = createRemoteJWKSet(new URL(jwksUri));
for (const file of process.argv.slice(2)) {
  const { access_token: token } = JSON.parse(readFileSync(file, "utf8"));
  const { payload } = await jwtVerify(token, jwks, { issuer, audience, algorithms: ["RS256"] });
  if (payload.tid !== process.env.AzureAd__TenantId || payload.ver !== "2.0" || payload.scp !== "access_as_user") {
    throw new Error(`unexpected claims in ${file}: ${JSON.stringify(payload)}`);
  }
  const wrongAudience = await jwtVerify(token, jwks, { issuer, audience: `api://${audience}` }).then(() => true, () => false);
  if (wrongAudience) throw new Error("an access token validated for the wrong audience");
}
console.log("jose: ok");
