# Cloud Run (gcloud run deploy --source .) or any container host.
FROM node:22-slim

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund \
 # Keep only what runs here (Linux x64, CPU). Drops the 272 MB CUDA provider, other OS/arch
 # builds and the browser runtime, keeping the image under Artifact Registry's 0.5 GB free tier.
 && cd node_modules/onnxruntime-node/bin/napi-v6 \
 && rm -rf win32 darwin linux/arm64 linux/x64/libonnxruntime_providers_cuda.so linux/x64/libonnxruntime_providers_tensorrt.so \
 && rm -rf /app/node_modules/onnxruntime-web

# Model weights come from Hugging Face at pinned commits and must match models.sha256.
COPY fetch-models.mjs models.sha256 ./
RUN node fetch-models.mjs /app/models

COPY server.mjs url-input.mjs ./
ENV PORT=7860 MODELS_DIR=/app/models NODE_ENV=production
USER node
EXPOSE 7860
CMD ["node", "server.mjs"]
