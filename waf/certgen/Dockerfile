# Small one-shot image for the local CA (waf/certgen/certgen.sh). openssl is installed at build time, so a restart
# needs no internet and the image is scanned by Trivy like our other images.
FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
RUN apk add --no-cache openssl && apk upgrade --no-cache
COPY waf/certgen/certgen.sh /certgen.sh
# Runs as root only to hand the key to uid 101 (BunkerWeb); compose drops all other capabilities.
ENTRYPOINT ["/bin/sh", "/certgen.sh"]
