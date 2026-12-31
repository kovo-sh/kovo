FROM node:22-bookworm-slim
WORKDIR /app
COPY --chown=node package.json ./
RUN npm install --ignore-scripts --no-audit --no-fund
COPY --chown=node . .
RUN npm run build
USER node
