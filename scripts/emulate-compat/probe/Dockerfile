# Probe image for the Emulate compatibility suite (built and run by ../run.mts). One image serves both roles: the
# Emulate server (`node node_modules/emulate/dist/index.js start ...`) and the probe client (`node main.js`).
# Every download is pinned: the base image by digest, npm packages by package-lock integrity (`npm ci`), and the Stripe
# OpenAPI spec by SHA-256. Containers run as the unprivileged `node` user.
FROM node:24-alpine@sha256:0b019592717d952c939500c73f855a8441f7b6d0b9ad4b4cdcaf086c7de477c4
ADD --checksum=sha256:7cff4cc46d0654101a36a3302f7544640f5f73e4f3cad6f264f0e23c19fa1776 \
  https://raw.githubusercontent.com/stripe/openapi/v2608/openapi/spec3.json /opt/specs/stripe-spec3.json
WORKDIR /opt/probe
COPY probe.package.json package.json
COPY probe.package-lock.json package-lock.json
RUN npm ci --ignore-scripts --no-audit --no-fund && chmod -R a+rX /opt
COPY seed.json lib.js oauth.js main.js ./
COPY services ./services
RUN chmod -R a+rX /opt
USER node
