# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM node:22-alpine AS builder

WORKDIR /build

COPY package.json ./
COPY src ./src
COPY bin ./bin
COPY packaging/build-release.js ./packaging/build-release.js

RUN npm run build:release

FROM node:22-alpine AS runtime

ARG VERSION="2.6.2"
ARG REVISION=""
ARG CREATED=""

LABEL org.opencontainers.image.title="VeilBreak" \
      org.opencontainers.image.description="Zero-dependency anti-stealth, Firecrawl/AI-crawler & multi-engine browser integrity gate" \
      org.opencontainers.image.url="https://github.com/HusX99/veilbreak" \
      org.opencontainers.image.source="https://github.com/HusX99/veilbreak" \
      org.opencontainers.image.documentation="https://github.com/HusX99/veilbreak/blob/main/docs/PACKAGING.md" \
      org.opencontainers.image.vendor="HusX99" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.created="${CREATED}"

ENV NODE_ENV=production

# Patch base OS packages and strip unused package managers (npm/npx/corepack/yarn)
# from the zero-dependency runtime image to eliminate their CVE surface.
RUN apk upgrade --no-cache && \
    rm -rf /usr/local/lib/node_modules \
           /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack \
           /opt/yarn* /usr/local/bin/yarn /usr/local/bin/yarnpkg && \
    mkdir -p /usr/share/veilbreak /usr/share/licenses/veilbreak && \
    chmod 0755 /usr/share/veilbreak /usr/share/licenses/veilbreak

COPY --from=builder --chmod=0755 /build/dist/veilbreak-cli.cjs /usr/local/bin/veilbreak
COPY --from=builder --chmod=0644 /build/dist/veilbreak-gate.js /usr/share/veilbreak/veilbreak-gate.js
COPY --from=builder --chmod=0644 /build/dist/veilbreak-gate.balanced.js /usr/share/veilbreak/veilbreak-gate.balanced.js
COPY --from=builder --chmod=0644 /build/dist/SRI.txt /usr/share/veilbreak/SRI.txt
COPY --chmod=0644 LICENSE /usr/share/licenses/veilbreak/LICENSE

WORKDIR /home/node
USER node

ENTRYPOINT ["/usr/local/bin/veilbreak"]
CMD ["--help"]
