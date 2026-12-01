# MerkleVote-RF pilot image: coordinator, validators (ABCI app + CometBFT) and the one-time setup job.
ARG BASE=node:22-bookworm-slim
FROM ${BASE}
ARG CMT_VERSION=0.38.17
ARG TARGETARCH
RUN apt-get update && apt-get install -y --no-install-recommends openssl ca-certificates curl tini \
 && rm -rf /var/lib/apt/lists/*
# CometBFT release binary, checked against the release's published checksums
RUN set -eu; f="cometbft_${CMT_VERSION}_linux_${TARGETARCH:-amd64}.tar.gz"; cd /tmp; \
    curl -fsSLO "https://github.com/cometbft/cometbft/releases/download/v${CMT_VERSION}/${f}"; \
    curl -fsSLO "https://github.com/cometbft/cometbft/releases/download/v${CMT_VERSION}/SHA256SUMS-${CMT_VERSION}.txt"; \
    grep " ${f}\$" "SHA256SUMS-${CMT_VERSION}.txt" | sha256sum -c -; \
    tar -xzf "$f" -C /usr/local/bin cometbft; rm -f /tmp/cometbft_* /tmp/SHA256SUMS-*; cometbft version
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY bft/package.json bft/package-lock.json ./bft/
RUN cd bft && npm ci --no-audit --no-fund
COPY . .
RUN sed -i 's/\r$//' deploy/node-entry.sh && chmod +x deploy/node-entry.sh && node deploy/build_web.js
ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["node", "deploy/coordinator.js"]
