# Static SPA served by an unprivileged nginx (runs as uid 101, listens on 8080).
FROM nginxinc/nginx-unprivileged:1.31.7-alpine@sha256:b5047b9b76845eac124358373c6852377c52e4b05834a47647e955dd91cb8f1e
# Pull in OS security fixes newer than the base image (found by Trivy: CVE-2026-111497 in brotli-libs).
USER root
RUN apk upgrade --no-cache
COPY spa/nginx.conf /etc/nginx/conf.d/default.conf
COPY spa/security-headers.conf /etc/nginx/snippets/security-headers.conf
COPY spa/index.html /usr/share/nginx/html/index.html
COPY spa/css/ /usr/share/nginx/html/css/
COPY spa/js/ /usr/share/nginx/html/js/
# The base image already runs as uid 101 (nginx); state it explicitly.
USER 101
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=3s --retries=5 CMD wget -q -O /dev/null http://127.0.0.1:8080/ || exit 1
