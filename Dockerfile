# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM ghcr.io/openasy/base-build:0.1.0 AS build
COPY . .
RUN --mount=type=cache,target=/root/.npm openasy-build

# Node runs the TypeScript sources directly; only production dependencies are copied. deception holds no cloud
# credentials: AWS key canaries are found in CloudTrail events a pipeline sends (ADR 0057).
FROM ghcr.io/openasy/base:0.1.0
COPY --from=build /out /
# Everything that is written goes to /data, so the root filesystem can be read-only (ADR 0022).
ENV DECEPTION_DB=/data/deception.db
VOLUME /data
# 8080: UI, API and canary URLs. 5353/udp: DNS canaries, when DECEPTION_DNS_ZONE is set.
EXPOSE 8080 5353/udp
