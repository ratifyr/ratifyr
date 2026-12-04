# Sourced by the fake IdP selftests. The token checks act as a generated Python app's HTTP clients
# (requests, httpx, PyJWT over cryptography) trusting the fake CA through the env vars the app gets.
# The image's own python3 carries no third-party package, so those clients go into a throwaway venv,
# pinned so the selftest is reproducible. Prints the venv's python.
selftest_python() {
  d=$(mktemp -d)
  UV_CACHE_DIR="$d/cache" uv venv -q --python /usr/bin/python3 "$d/venv" >&2
  UV_CACHE_DIR="$d/cache" uv pip install -q --python "$d/venv/bin/python" \
    httpx==0.28.1 requests==2.34.2 pyjwt==2.13.0 cryptography==50.0.2 >&2
  echo "$d/venv/bin/python"
}
