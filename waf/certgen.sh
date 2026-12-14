#!/bin/sh
# One-shot: creates a local CA and a TLS certificate for app.localhost + auth.localhost (idempotent).
# Replaces Let's Encrypt for a local deployment. Import certs/ca.crt in your browser/OS to trust it.
set -eu
apk add --no-cache openssl >/dev/null
chmod 755 /certs
cd /certs
if [ -s server.crt ] && openssl x509 -checkend 604800 -noout -in server.crt >/dev/null 2>&1; then
  echo "certificate present and valid for > 7 days"; exit 0
fi
umask 077
if [ ! -s ca.key ]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 825 \
    -subj "/CN=Unbreakable local CA" -keyout ca.key -out ca.crt \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign"
fi
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=app.localhost" \
  -keyout server.key -out server.csr
cat > ext.cnf <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:app.localhost,DNS:auth.localhost
EOF
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 397 -sha256 \
  -extfile ext.cnf -out server.crt
rm -f server.csr ext.cnf ca.srl
# BunkerWeb runs as uid/gid 101; the CA key stays readable by root only.
chown 101:101 server.key server.crt && chmod 640 server.key && chmod 644 server.crt ca.crt && chmod 600 ca.key
echo "certificate generated"
