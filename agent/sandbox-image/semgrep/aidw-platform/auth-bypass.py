# Fixture for `semgrep --test` -- never shipped in the image.
import os

import jwt
import requests

# ruleid: auth-bypass-jwt-verification-off-python
claims = jwt.decode(token, options={"verify_signature": False})
# ruleid: auth-bypass-jwt-verification-off-python
claims = jwt.decode(token, key, options={'verify_aud': False})
# ruleid: auth-bypass-jwt-verification-off-python
claims = jwt.decode(token, options=dict(verify_signature=False))
# ruleid: auth-bypass-jwt-verification-off-python
opts['verify_exp'] = False
# ruleid: auth-bypass-jwt-verification-off-python
claims = jwt.decode(get_token(request), verify=False)
# ruleid: auth-bypass-jwt-verification-off-python
claims = jwt.decode(token, key, algorithms=["HS256", "none"])
# ok: auth-bypass-jwt-verification-off-python
claims = jwt.decode(token, key, algorithms=["RS256"], audience=AUD)
# ok: auth-bypass-jwt-verification-off-python
resp = requests.get(url, verify=False)
# ok: auth-bypass-jwt-verification-off-python
strict = opts.get("verify_exp") == False

# ruleid: auth-bypass-any-tenant-authority
AUTHORITY = "https://login.microsoftonline.com/common"
# ok: auth-bypass-any-tenant-authority
TENANT_ID = os.environ.get("AzureAd__TenantId", "")


def login(username, password):
    # ruleid: auth-bypass-hardcoded-password-check
    return username == "admin" and password == "admin123"


def matches(password, confirm):
    # ok: auth-bypass-hardcoded-password-check
    return password == confirm
