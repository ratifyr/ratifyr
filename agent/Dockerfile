# Agent image: the FastAPI/LangGraph service on ratifyr's chiselled base-python (no shell, no package
# manager, non-root uid 10001). Builder stages run on ubuntu:26.04, the release the base is cut from.

# The base, pinned by digest. No registry holds it yet (ratifyr/images publishes it): build with
# --build-arg BASE_PYTHON=<local name>@sha256:<id>. The all-zero default can never be pulled, so a build
# that forgets it fails instead of taking an unpinned tag. Release item: the published digest goes here.
ARG BASE_PYTHON=ghcr.io/ratifyr/base-python@sha256:0000000000000000000000000000000000000000000000000000000000000000

# The ratifyr/stacks templates the pipeline copies into repositories, at the commit
# templates.lock.json pins (fetch-templates.sh). A fork bakes its own in with
# --build-arg TEMPLATES_REPO=<url> --build-arg TEMPLATES_REF=<its ref>. A local clone (offline, or
# before the public repository exists): --build-context stacks=<path to the clone>
# --build-arg TEMPLATES_REPO=/stacks. Without that build context, `stacks` is this empty stage.
FROM scratch AS stacks

# Build-time inputs from the repository root, for the image's generated notices (the `notices` stage):
# scripts/notices.py and its helpers, license-policy.json, LICENSE, .github/syft-image.yaml. Every build
# passes --build-context repo=<repository root>; without it this stage is empty and the build fails at
# the notices stage's first COPY, so no image ships without its notices.
FROM scratch AS repo

# The runtime: the final stage builds on this one, so the telemetry opt-outs are set once here.
FROM ${BASE_PYTHON} AS pybase
# Vendor telemetry and update checks off (telemetry-optouts.env; scripts/check-telemetry-env.mjs)
ENV NEXT_TELEMETRY_DISABLED=1 \
    COPILOTKIT_TELEMETRY_DISABLED=true \
    npm_config_update_notifier=false \
    npm_config_fund=false \
    YARN_ENABLE_TELEMETRY=0 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    DOCKER_CLI_HINTS=false \
    DOTNET_CLI_TELEMETRY_OPTOUT=1 \
    DOTNET_NOLOGO=1 \
    DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE=true \
    DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1 \
    POWERSHELL_TELEMETRY_OPTOUT=1 \
    POWERSHELL_UPDATECHECK=Off \
    NG_CLI_ANALYTICS=false \
    FUNCTIONS_CORE_TOOLS_TELEMETRY_OPTOUT=1 \
    AZURE_CORE_COLLECT_TELEMETRY=false \
    AZURE_CORE_SURVEY_MESSAGE=false \
    GH_NO_UPDATE_NOTIFIER=1 \
    MISE_DISABLE_UPDATE_WARNING=1 \
    CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 \
    DISABLE_TELEMETRY=1 \
    DISABLE_ERROR_REPORTING=1 \
    DISABLE_AUTOUPDATER=1 \
    DISABLE_BUG_COMMAND=1 \
    RTK_TELEMETRY_DISABLED=1 \
    SEMGREP_SEND_METRICS=off \
    SEMGREP_ENABLE_VERSION_CHECK=0 \
    DOTNET_SDK_VULNERABILITY_CHECK_DISABLE=true \
    TRIVY_SKIP_VERSION_CHECK=true \
    GRYPE_CHECK_FOR_APP_UPDATE=false \
    SYFT_CHECK_FOR_APP_UPDATE=false \
    NUXT_TELEMETRY_DISABLED=1 \
    ASTRO_TELEMETRY_DISABLED=1 \
    TURBO_TELEMETRY_DISABLED=1 \
    STORYBOOK_DISABLE_TELEMETRY=1 \
    GATSBY_TELEMETRY_DISABLED=1 \
    CHECKPOINT_DISABLE=1 \
    EXPO_NO_TELEMETRY=1 \
    VERCEL_TELEMETRY_DISABLED=1 \
    WRANGLER_SEND_METRICS=false \
    NETLIFY_TELEMETRY_DISABLED=1 \
    DENO_NO_UPDATE_CHECK=1 \
    DO_NOT_TRACK=1 \
    SAM_CLI_TELEMETRY=0 \
    CLOUDSDK_CORE_DISABLE_USAGE_REPORTING=true \
    PULUMI_SKIP_UPDATE_CHECK=true \
    STRIPE_CLI_TELEMETRY_OPTOUT=1 \
    K6_NO_USAGE_REPORT=true

# Builder stages: ubuntu:26.04 with the libraries base-python's CPython links, so the venv is built
# against the exact interpreter the runtime carries.
FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS build
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
# Vendor telemetry and update checks off (telemetry-optouts.env; scripts/check-telemetry-env.mjs)
ENV NEXT_TELEMETRY_DISABLED=1 \
    COPILOTKIT_TELEMETRY_DISABLED=true \
    npm_config_update_notifier=false \
    npm_config_fund=false \
    YARN_ENABLE_TELEMETRY=0 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    DOCKER_CLI_HINTS=false \
    DOTNET_CLI_TELEMETRY_OPTOUT=1 \
    DOTNET_NOLOGO=1 \
    DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE=true \
    DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1 \
    POWERSHELL_TELEMETRY_OPTOUT=1 \
    POWERSHELL_UPDATECHECK=Off \
    NG_CLI_ANALYTICS=false \
    FUNCTIONS_CORE_TOOLS_TELEMETRY_OPTOUT=1 \
    AZURE_CORE_COLLECT_TELEMETRY=false \
    AZURE_CORE_SURVEY_MESSAGE=false \
    GH_NO_UPDATE_NOTIFIER=1 \
    MISE_DISABLE_UPDATE_WARNING=1 \
    CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 \
    DISABLE_TELEMETRY=1 \
    DISABLE_ERROR_REPORTING=1 \
    DISABLE_AUTOUPDATER=1 \
    DISABLE_BUG_COMMAND=1 \
    RTK_TELEMETRY_DISABLED=1 \
    SEMGREP_SEND_METRICS=off \
    SEMGREP_ENABLE_VERSION_CHECK=0 \
    DOTNET_SDK_VULNERABILITY_CHECK_DISABLE=true \
    TRIVY_SKIP_VERSION_CHECK=true \
    GRYPE_CHECK_FOR_APP_UPDATE=false \
    SYFT_CHECK_FOR_APP_UPDATE=false \
    NUXT_TELEMETRY_DISABLED=1 \
    ASTRO_TELEMETRY_DISABLED=1 \
    TURBO_TELEMETRY_DISABLED=1 \
    STORYBOOK_DISABLE_TELEMETRY=1 \
    GATSBY_TELEMETRY_DISABLED=1 \
    CHECKPOINT_DISABLE=1 \
    EXPO_NO_TELEMETRY=1 \
    VERCEL_TELEMETRY_DISABLED=1 \
    WRANGLER_SEND_METRICS=false \
    NETLIFY_TELEMETRY_DISABLED=1 \
    DENO_NO_UPDATE_CHECK=1 \
    DO_NOT_TRACK=1 \
    SAM_CLI_TELEMETRY=0 \
    CLOUDSDK_CORE_DISABLE_USAGE_REPORTING=true \
    PULUMI_SKIP_UPDATE_CHECK=true \
    STRIPE_CLI_TELEMETRY_OPTOUT=1 \
    K6_NO_USAGE_REPORT=true
# Builder stage on a digest-pinned base: nothing it installs reaches the runtime image.
# hadolint ignore=DL3008
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl git gnupg       libssl3t64 libsqlite3-0 libffi8 libbz2-1.0 liblzma5 libuuid1     && rm -rf /var/lib/apt/lists/*

FROM build AS templates
ARG TEMPLATES_REPO=
ARG TEMPLATES_REF=
COPY templates.lock.json fetch-templates.sh /build/
# safe.directory: a bind-mounted clone belongs to another user, which git otherwise refuses to read.
RUN --mount=type=bind,from=stacks,target=/stacks     git config --global --add safe.directory '*'     && sh /build/fetch-templates.sh /out/templates

# msodbcsql18 (session_store.py's pyodbc/aioodbc link the ODBC driver manager, which the base carries),
# libpq5 and the libraries it links that the base lacks (libldap2, libsasl2-2; psycopg's C module links
# libpq), and the license texts of what the runtime adds, staged under /stage for one COPY.
FROM build AS driver
# Ubuntu images tell dpkg to skip /usr/share/doc; the driver's EULA and the copyright files live there.
# Builder stage on a digest-pinned base: nothing it installs reaches the runtime image.
# hadolint ignore=DL3008
RUN rm -f /etc/dpkg/dpkg.cfg.d/excludes     && curl -fsSL -o /tmp/ms.deb https://packages.microsoft.com/config/ubuntu/26.04/packages-microsoft-prod.deb     && dpkg -i /tmp/ms.deb && rm /tmp/ms.deb     && apt-get update && ACCEPT_EULA=Y apt-get install -y --no-install-recommends msodbcsql18 libpq5     && rm -rf /var/lib/apt/lists/*
# The driver, its registration and a dpkg status.d entry so scanners see the package; its EULA doubles
# as the copyright file. The Ubuntu libraries whole (every file dpkg lists, copyright included), each
# with its status.d entry. The static docker CLI below ships no license file: Apache-2.0 LICENSE and
# NOTICE from docker/cli at the copied binary's version, checked by sha256.
ARG DOCKER_CLI_VERSION=29.10.0
# SHELL (bash -o pipefail) is inherited from the build stage; hadolint does not follow FROM build.
# hadolint ignore=DL4006
RUN set -eu; mkdir -p /stage/etc /stage/var/lib/dpkg/status.d /stage/usr/share/doc /stage/licenses/msodbcsql18 /stage/licenses/docker;     cp -a --parents /opt/microsoft/msodbcsql18 /stage/; cp /etc/odbcinst.ini /stage/etc/odbcinst.ini;     cp -a /usr/share/doc/msodbcsql18 /stage/usr/share/doc/;     cp /usr/share/doc/msodbcsql18/LICENSE.txt /stage/usr/share/doc/msodbcsql18/copyright;     cp /usr/share/doc/msodbcsql18/LICENSE.txt /stage/licenses/msodbcsql18/LICENSE.txt;     for p in libpq5 libldap2 libsasl2-2; do dpkg -L "$p" | while read -r f; do if [ -f "$f" ] || [ -L "$f" ]; then cp -a --parents "$f" /stage/; fi; done; done;     for p in msodbcsql18 libpq5 libldap2 libsasl2-2; do dpkg -s "$p" | grep -v '^Status:' > /tmp/s; { head -1 /tmp/s; echo "Status: install ok installed"; tail -n +2 /tmp/s; } > "/stage/var/lib/dpkg/status.d/$p"; done;     d=/stage/licenses/docker;     curl -fsSL -o "$d/LICENSE" "https://raw.githubusercontent.com/docker/cli/v${DOCKER_CLI_VERSION}/LICENSE";     curl -fsSL -o "$d/NOTICE" "https://raw.githubusercontent.com/docker/cli/v${DOCKER_CLI_VERSION}/NOTICE";     printf "%s  $d/LICENSE\n%s  $d/NOTICE\n" 2d81ea060825006fc8f3fe28aa5dc0ffeb80faf325b612c955229157b8c10dc0       a8c869fbda819afb8d80e0ac19bac52e766bc6c19cb38cf94f52d64c4be2aab6 | sha256sum -c - >/dev/null

FROM build AS venv
# psycopg's C module (psycopg[c], pyproject.toml) builds from source against libpq: pg_config and the
# headers from libpq-dev, a C compiler; uv checks its build dependencies against the sha256 sums in
# pyproject.toml's [tool.uv] build-constraint-dependencies. Builder stage on a digest-pinned base: nothing it installs
# reaches the runtime image (the driver stage stages libpq5 there).
# hadolint ignore=DL3008
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev libpq-dev     && rm -rf /var/lib/apt/lists/*
COPY --from=pybase /usr/local /usr/local
COPY --from=ghcr.io/astral-sh/uv:0.13.9@sha256:d3b601f0c7b118bc1753febf7c41cc80981df678445e0254284eecf84db79a7d /uv /usr/local/bin/uv
ENV UV_PYTHON=/usr/local/bin/python3.12 UV_PYTHON_DOWNLOADS=never UV_LINK_MODE=copy
WORKDIR /app
COPY pyproject.toml uv.lock ./
# --extra move: pyodbc and azure-identity for the one-time move from SQL Server (compose's `move` service), Azure
# SQL's token mode included. msodbcsql18 above stays for it.
RUN uv sync --frozen --no-dev --no-install-project --extra move
COPY . .
# No bytecode in the image (read-only root: Python compiles in memory); uv's lock file is world-writable,
# and nothing in /app may be. data/ (checkpoints, run locks; a volume in compose) and agent-work/ are the
# only paths the agent writes.
# SHELL (bash -o pipefail) is inherited from the build stage; hadolint does not follow FROM build.
# hadolint ignore=DL4006
RUN set -eu; rm -f /app/.venv/.lock; find /app -name __pycache__ -type d -prune -exec rm -rf {} +;     mkdir -p /app/data /app/agent-work; chown 10001:10001 /app/data /app/agent-work;     if find /app -xdev -perm -0002 ! -type l | grep .; then echo "world-writable files in /app" >&2; exit 1; fi

FROM pybase AS image
COPY --from=driver /stage/ /
# The static docker CLI: SANDBOX_PROVIDER=local starts sandbox containers through the host's Docker
# socket (docker-compose.yml mounts it). Without a socket the binary is simply unused.
COPY --from=docker:cli@sha256:34507eb5069d8be82c95dd3b6987d4250fd5fee49b82e2509b7d7a7030740d6d /usr/local/bin/docker /usr/local/bin/docker
# Root-owned code; only data/ and agent-work/ belong to the agent user (ownership kept from the venv stage).
COPY --from=venv /app /app
# Root-owned too: the agent process cannot change what it copies into repositories. AIDW_TEMPLATES_DIR's
# default ("templates", relative to /app) names it; a mounted fork replaces it.
COPY --from=templates /out/templates /app/templates
# No az CLI and no az login: the Azure Container Instances provider is disabled (sandbox/factory.py
# selects a stub), and re-enabling it means adding both back (sandbox/azure_aci.py).
ENV PATH=/app/.venv/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin     PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PORT=8123
WORKDIR /app
USER 10001:10001
EXPOSE 8123

# /healthz answers as soon as the app serves, before the database is reachable (main.py); its body
# says whether the database has been reached yet. Python's own urllib: the image has no curl.
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3     CMD ["/app/.venv/bin/python", "-c", "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:%s/healthz' % os.environ.get('PORT', '8123'), timeout=4)"]

# main.py's _serve: uvicorn on $PORT with the graceful-shutdown bound (an attached tab's stream would
# otherwise keep the lifespan's cleanup from ever running on docker stop).
ENTRYPOINT ["/app/.venv/bin/python", "main.py"]

# The notices for exactly what `image` holds: its whole filesystem is copied here and cataloged, so the
# list can't drift from the image (scripts/image-notices/image-notices.sh). The venv stage has curl and
# the base's CPython the scripts need.
FROM venv AS notices
COPY --from=repo LICENSE license-policy.json /repo/
COPY --from=repo .github/syft-image.yaml /repo/.github/
COPY --from=repo scripts/notices.py scripts/sbom_licenses.py scripts/repo_licenses.py /repo/scripts/
COPY --from=repo scripts/security-checks/versions.sh /repo/scripts/security-checks/
COPY --from=repo scripts/image-notices/ /repo/scripts/image-notices/
COPY --from=image / /rootfs/
RUN bash /repo/scripts/image-notices/image-notices.sh /rootfs ratifyr-agent /repo/scripts/image-notices/agent.md /out

FROM image
# ratifyr's LICENSE and the generated notices replace the base's two files (the base's LICENSE is kept
# inside the notices as ratifyr-images); /licenses/<tool>/ directories stay.
COPY --from=notices /out/ /licenses/
ARG IMAGE_TAG=dev
ARG IMAGE_SOURCE=https://github.com/ratifyr/ratifyr
LABEL org.opencontainers.image.title="ratifyr-agent" \
      org.opencontainers.image.description="ratifyr agent: the pipeline service that runs sessions in sandbox containers" \
      org.opencontainers.image.licenses="BUSL-1.1" \
      org.opencontainers.image.vendor="Bancroftway Systems" \
      org.opencontainers.image.source="${IMAGE_SOURCE}" \
      org.opencontainers.image.version="${IMAGE_TAG}"
