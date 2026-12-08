#
# Multi-stage Dockerfile for Pentest Agent
# Uses Chainguard Wolfi for minimal attack surface and supply chain security

# Builder stage - Install tools and dependencies
FROM cgr.dev/chainguard/wolfi-base:latest AS builder

# Install system dependencies available in Wolfi
RUN apk update && apk add --no-cache \
    # Core build tools
    build-base \
    git \
    curl \
    wget \
    ca-certificates \
    # Language runtimes
    nodejs-22 \
    npm \
    # Java toolchain to build the offline JavaParser/Symbol-Solver resolver JAR
    openjdk-21 \
    maven-3.9 \
    # Additional utilities
    bash

# Route npm/pnpm downloads through a domestic (China) registry mirror.
# The upstream registry is slow and intermittently unreachable from CN networks.
ENV npm_config_registry=https://registry.npmmirror.com

# Install pnpm
RUN --mount=type=cache,target=/root/.npm \
    npm install -g --ignore-scripts pnpm@10.33.0

# Build Node.js application in builder to avoid QEMU emulation failures in CI
WORKDIR /app

# Copy workspace manifests for install layer caching
COPY package.json pnpm-workspace.yaml pnpm-lock.yaml .npmrc ./
COPY apps/worker/package.json ./apps/worker/
COPY apps/cli/package.json ./apps/cli/

RUN --mount=type=cache,target=/root/.local/share/pnpm/store \
    pnpm install --frozen-lockfile

COPY . .

# Build worker. CLI not needed in Docker
RUN pnpm --filter @shannon/worker run build

# Build the offline Java security symbol resolver (JavaParser + Symbol Solver).
# Pinned dependency versions live in tools/java-security-symbol-resolver/pom.xml; the shaded JAR
# becomes fully offline and is shipped into the runtime image below.
ENV JAVA_HOME=/usr/lib/jvm/java-21-openjdk

# Route Maven Central through a domestic (China) mirror.
RUN mkdir -p /root/.m2 && printf '%s\n' \
    '<settings xmlns="http://maven.apache.org/SETTINGS/1.0.0"><mirrors><mirror><id>aliyun-public</id><name>aliyun public</name><url>https://maven.aliyun.com/repository/public</url><mirrorOf>central</mirrorOf></mirror></mirrors></settings>' \
    > /root/.m2/settings.xml

RUN --mount=type=cache,target=/root/.m2/repository \
    cd tools/java-security-symbol-resolver && mvn -B -q package -DskipTests && \
    test -s target/java-security-symbol-resolver.jar

# Production-only deps (pnpm recommends install --prod over prune in monorepos)
RUN --mount=type=cache,target=/root/.local/share/pnpm/store \
    rm -rf node_modules apps/*/node_modules && pnpm install --frozen-lockfile --prod

# Runtime stage - Minimal production image
FROM cgr.dev/chainguard/wolfi-base:latest AS runtime

# Lifecycle protocol consumed by the CLI before it trusts a container workflow-id label.
LABEL shannon.worker-protocol="workflow-id-v1"

# Install only runtime dependencies
USER root
RUN apk update && apk add --no-cache \
    # Core utilities
    git \
    bash \
    curl \
    # Pi's grep/find tools must work without downloading binaries at scan time
    ripgrep \
    fd \
    ca-certificates \
    shadow \
    # Typst tarball decompression
    xz \
    # Language runtimes (minimal)
    nodejs-22 \
    npm \
    python3 \
    # JRE for the offline Java security symbol resolver (JavaParser + Symbol Solver).
    # The -default-jvm metapackage pulls java-common-jre, which installs /usr/bin/java.
    openjdk-21-default-jvm \
    # Chromium browser and dependencies for Playwright
    chromium \
    # Additional libraries Chromium needs
    nss \
    freetype \
    harfbuzz \
    # X11 libraries for headless browser
    libx11 \
    libxcomposite \
    libxdamage \
    libxext \
    libxfixes \
    libxrandr \
    mesa-gbm \
    # Font rendering
    fontconfig

# Playwright CLI + its browser are heavy downloads that only depend on the
# package set above. Install them BEFORE copying app sources so a source-only
# change reuses this cached layer instead of re-downloading Chromium (~19 min).
WORKDIR /app
RUN --mount=type=cache,target=/root/.npm \
    npm_config_registry=https://registry.npmmirror.com \
    npm install -g --ignore-scripts @playwright/cli@0.1.1
RUN mkdir -p /tmp/.claude/skills && \
    playwright-cli install --skills && \
    cp -r .claude/skills/playwright-cli /tmp/.claude/skills/ && \
    rm -rf .claude

# Install Typst (report PDF compilation)
ARG TYPST_VERSION=0.14.2
ARG TYPST_MIRROR_BASE_URL=https://gh-proxy.org/https://github.com/typst/typst/releases/download
ARG TYPST_FALLBACK_BASE_URL=https://github.com/typst/typst/releases/download
RUN case "$(uname -m)" in \
      x86_64) TYPST_ARCH=x86_64-unknown-linux-musl ;; \
      aarch64) TYPST_ARCH=aarch64-unknown-linux-musl ;; \
      *) echo "unsupported arch $(uname -m)" && exit 1 ;; \
    esac && \
    mkdir -p /tmp/typst-dl /usr/local/bin && cd /tmp/typst-dl && \
    TYPST_FILE="typst-${TYPST_ARCH}.tar.xz" && \
    TYPST_MIRROR_URL="${TYPST_MIRROR_BASE_URL}/v${TYPST_VERSION}/${TYPST_FILE}" && \
    TYPST_FALLBACK_URL="${TYPST_FALLBACK_BASE_URL}/v${TYPST_VERSION}/${TYPST_FILE}" && \
    if ! (curl -fL --retry 3 --retry-delay 2 --connect-timeout 15 --max-time 300 \
      "${TYPST_MIRROR_URL}" -o typst.tar.xz && xz -t typst.tar.xz); then \
      echo "Typst mirror unavailable, falling back to GitHub" && \
      rm -f typst.tar.xz && \
      curl -fL --retry 3 --retry-delay 2 --connect-timeout 15 --max-time 300 \
        "${TYPST_FALLBACK_URL}" -o typst.tar.xz && \
      xz -t typst.tar.xz; \
    fi && \
    xz -d typst.tar.xz && \
    tar -xf typst.tar && \
    mv "typst-${TYPST_ARCH}/typst" /usr/local/bin/typst && \
    chmod +x /usr/local/bin/typst && \
    cd / && rm -rf /tmp/typst-dl && \
    typst --version

# Create non-root user
RUN addgroup -g 1001 pentest && \
    adduser -u 1001 -G pentest -s /bin/bash -D pentest

# System-level git config (survives UID remapping in entrypoint)
RUN git config --system user.email "agent@localhost" && \
    git config --system user.name "Pentest Agent" && \
    git config --system --add safe.directory '*'

# Set working directory
WORKDIR /app

# Copy only what the worker needs (skip CLI source, infra, tsdown artifacts)
COPY --from=builder /app/package.json /app/pnpm-workspace.yaml /app/pnpm-lock.yaml /app/.npmrc /app/
COPY --from=builder /app/node_modules /app/node_modules
COPY --from=builder /app/apps/worker /app/apps/worker
COPY --from=builder /app/apps/cli/package.json /app/apps/cli/package.json
# Offline JavaParser/Symbol-Solver resolver JAR (built in the builder stage).
COPY --from=builder /app/tools/java-security-symbol-resolver/target/java-security-symbol-resolver.jar /app/tools/java-security-symbol-resolver/java-security-symbol-resolver.jar

# Third-party license and notice material travels with the distributed image
COPY LICENSE THIRD_PARTY_NOTICES.md /usr/share/licenses/shannon/
COPY LICENSES/ /usr/share/licenses/shannon/LICENSES/

# PDF fonts travel with the template; fail the build if its Chinese fallback is absent.
RUN test -s /app/apps/worker/templates/typst/assets/fonts/NotoSansCJK-Regular.ttc && \
    test -s /app/apps/worker/templates/typst/assets/fonts/NotoSansCJK-Bold.ttc && \
    typst fonts --ignore-system-fonts --font-path /app/apps/worker/templates/typst/assets/fonts | \
      rg -q 'Noto Sans CJK SC'

# Symlink CLI tools onto PATH
RUN ln -s /app/apps/worker/dist/scripts/save-deliverable.js /usr/local/bin/save-deliverable && \
    chmod +x /app/apps/worker/dist/scripts/save-deliverable.js && \
    ln -s /app/apps/worker/dist/scripts/shannon-curl.js /usr/local/bin/shannon-curl && \
    chmod +x /app/apps/worker/dist/scripts/shannon-curl.js && \
    ln -s /app/apps/worker/dist/scripts/generate-totp.js /usr/local/bin/generate-totp && \
    chmod +x /app/apps/worker/dist/scripts/generate-totp.js && \
    ln -s /app/apps/worker/dist/scripts/set-report-meta.js /usr/local/bin/set-report-meta && \
    chmod +x /app/apps/worker/dist/scripts/set-report-meta.js

# Create directories for session data and ensure proper permissions
RUN mkdir -p /app/sessions /app/repos /app/workspaces && \
    mkdir -p /tmp/.cache /tmp/.config /tmp/.npm /tmp/.pi/agent && \
    chmod 777 /app && \
    chmod 777 /tmp/.cache && \
    chmod 777 /tmp/.config && \
    chmod 777 /tmp/.npm && \
    chown -R pentest:pentest /app /tmp/.claude /tmp/.pi

COPY entrypoint.sh /app/entrypoint.sh
RUN chmod +x /app/entrypoint.sh

# Set environment variables
ENV NODE_ENV=production
ENV PATH="/usr/local/bin:$PATH"
ENV JAVA_HOME=/usr/lib/jvm/java-21-openjdk
ENV SHANNON_DOCKER=true
ENV PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1
ENV PLAYWRIGHT_MCP_EXECUTABLE_PATH=/usr/bin/chromium-browser
ENV npm_config_cache=/tmp/.npm
ENV HOME=/tmp
ENV XDG_CACHE_HOME=/tmp/.cache
ENV XDG_CONFIG_HOME=/tmp/.config

ENTRYPOINT ["/app/entrypoint.sh"]
CMD ["node", "apps/worker/dist/temporal/worker.js"]
