ARG NODE_IMAGE
FROM ${NODE_IMAGE}
ENV NEXT_TELEMETRY_DISABLED=1
RUN install -d -o node /app
USER node
WORKDIR /app
COPY --chown=node package.json package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY --chown=node . .
RUN node_modules/.bin/next build
CMD ["node_modules/.bin/next", "start", "--port", "3000"]
