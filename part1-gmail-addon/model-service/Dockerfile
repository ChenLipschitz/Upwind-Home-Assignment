# Hugging Face Space (Docker SDK) / any container host.
FROM node:22-slim

ARG MODEL_BASE=https://chenlipschitz.github.io/upwind-home-assignment/part1-gmail-addon/models
WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates \
 && rm -rf /var/lib/apt/lists/*

COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund \
 # Keep only what runs here (Linux x64, CPU). Drops the 272 MB CUDA provider, other OS/arch
 # builds and the browser runtime, keeping the image under Artifact Registry's 0.5 GB free tier.
 && cd node_modules/onnxruntime-node/bin/napi-v6 \
 && rm -rf win32 darwin linux/arm64 linux/x64/libonnxruntime_providers_cuda.so linux/x64/libonnxruntime_providers_tensorrt.so \
 && rm -rf /app/node_modules/onnxruntime-web

# Model weights are fetched at build time and must match the committed SHA-256 list.
COPY models.sha256 ./models/models.sha256
RUN cd models && awk '{print $2}' models.sha256 | while read -r f; do \
      mkdir -p "$(dirname "$f")" && curl -fsSL "$MODEL_BASE/$f" -o "$f"; \
    done && sha256sum -c models.sha256

COPY server.mjs ./
ENV PORT=7860 MODELS_DIR=/app/models NODE_ENV=production
USER node
EXPOSE 7860
CMD ["node", "server.mjs"]
