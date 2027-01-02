FROM node:26-alpine@sha256:86e5f875d14818ce8131f24a3e8936c20694140045b8f03b645e60534852424e
WORKDIR /srv
RUN mkdir /data && chown node:node /data
COPY --chown=node:node package.json ./
COPY --chown=node:node app ./app
COPY --chown=node:node shared ./shared
USER node
CMD ["node", "app/main.ts"]
