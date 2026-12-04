# Next.js frontend image: `output: "standalone"` (next.config.ts) on ratifyr's chiselled base-node (no
# shell, no npm, non-root uid 10001). The builder stages run on the official node:22-slim, pinned by digest.

# The runtime base, pinned by digest. No registry holds it yet (ratifyr/images publishes it): build with
# --build-arg BASE_NODE=<local name>@sha256:<id>. The all-zero default can never be pulled, so a build
# that forgets it fails instead of taking an unpinned tag. Release item: the published digest goes here.
ARG BASE_NODE=ghcr.io/ratifyr/base-node@sha256:0000000000000000000000000000000000000000000000000000000000000000

FROM node:22-slim@sha256:e9f565d32859f0cbfb52125eafe8be39390f24dac302dc3cdf566e8ba3ab21ee AS deps
WORKDIR /app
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
COPY package.json package-lock.json ./
# npm ci: package-lock.json is generated on Linux (commit 320c331), so it resolves every optional
# platform binary this build needs.
RUN npm ci --no-audit --no-fund

FROM node:22-slim@sha256:e9f565d32859f0cbfb52125eafe8be39390f24dac302dc3cdf566e8ba3ab21ee AS builder
WORKDIR /app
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
COPY --from=deps /app/node_modules ./node_modules
COPY . .
RUN npm run build
# sharp ships every platform's binaries (wasm32, musl, other CPUs) under @img: keep only this build's
# glibc pair. .next/cache is the one path the server writes (a tmpfs under compose's read-only root).
ARG TARGETARCH
RUN set -eu; arch=x64; [ "$TARGETARCH" = arm64 ] && arch=arm64;     if [ -d .next/standalone/node_modules/@img ]; then       for d in .next/standalone/node_modules/@img/sharp-*; do         case "${d##*/}" in "sharp-linux-$arch"|"sharp-libvips-linux-$arch") ;; *) rm -rf "$d" ;; esac;       done;     fi;     mkdir -p .next/standalone/.next/cache && chown 10001:10001 .next/standalone/.next/cache

FROM ${BASE_NODE} AS image
WORKDIR /app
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
ENV NODE_ENV=production PORT=3000 HOSTNAME=0.0.0.0
# Root-owned code; only .next/cache belongs to the server's user (ownership kept from the builder).
COPY --from=builder /app/public ./public
COPY --from=builder /app/.next/standalone ./
COPY --from=builder /app/.next/static ./.next/static
# The self-hosted font's license, where the generated notices pick it up (the `notices` stage).
COPY --from=builder /app/public/fonts/OFL.txt /licenses/noto-sans/LICENSE
USER 10001:10001
EXPOSE 3000

# /api/auth/providers is Auth.js's own unauthenticated route (src/proxy.ts lets /api/auth through):
# a 200 means the server booted and the auth stack loaded. node's built-in fetch, no curl in the image.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3     CMD ["node", "-e", "fetch('http://127.0.0.1:3000/api/auth/providers').then(r => process.exit(r.ok ? 0 : 1), () => process.exit(1))"]

CMD ["node", "server.js"]

# The notices for exactly what `image` holds: its whole filesystem is copied here and cataloged, so the
# list can't drift from the image -- the standalone server's traced node_modules, not the repository's
# full dependency list (scripts/image-notices/image-notices.sh). On the builder (its telemetry ENV); the
# scripts need python3 and curl.
FROM builder AS notices
# Builder stage on a digest-pinned base: nothing it installs reaches the runtime image.
# hadolint ignore=DL3008
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl python3 \
    && rm -rf /var/lib/apt/lists/*
COPY LICENSE license-policy.json /repo/
COPY .github/syft-image.yaml /repo/.github/
COPY scripts/notices.py scripts/sbom_licenses.py scripts/repo_licenses.py /repo/scripts/
COPY scripts/security-checks/versions.sh /repo/scripts/security-checks/
COPY scripts/image-notices/ /repo/scripts/image-notices/
COPY --from=image / /rootfs/
RUN bash /repo/scripts/image-notices/image-notices.sh /rootfs ratifyr-frontend /repo/scripts/image-notices/frontend.md /out

FROM image
# ratifyr's LICENSE and the generated notices replace the base's two files (the base's LICENSE is kept
# inside the notices as ratifyr-images); /licenses/<tool>/ directories stay.
COPY --from=notices /out/ /licenses/
ARG IMAGE_TAG=dev
ARG IMAGE_SOURCE=https://github.com/ratifyr/ratifyr
LABEL org.opencontainers.image.title="ratifyr-frontend" \
      org.opencontainers.image.description="ratifyr frontend: the Next.js web app" \
      org.opencontainers.image.licenses="BUSL-1.1" \
      org.opencontainers.image.vendor="Bancroftway Systems" \
      org.opencontainers.image.source="${IMAGE_SOURCE}" \
      org.opencontainers.image.version="${IMAGE_TAG}"
