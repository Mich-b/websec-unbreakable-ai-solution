#!/bin/sh
# One-shot: creates a local CA and a TLS certificate for app.localhost + auth.localhost (idempotent).
# Replaces Let's Encrypt for a local deployment. Import certs/ca.crt in your browser/OS to trust it.
#
# Because users are asked to trust this CA, it is limited as much as possible:
#  * nameConstraints: DNS names only under localhost, and no IP address at all - so never a real website;
#  * its private key exists only while this script runs: after signing the server certificate it is deleted.
#    A renewal (after ~13 months) therefore creates a new CA that must be imported again.
set -eu
chmod 755 /certs
cd /certs
if [ -s server.crt ] && openssl x509 -checkend 604800 -noout -in server.crt >/dev/null 2>&1 \
   && openssl x509 -noout -ext nameConstraints -in ca.crt 2>/dev/null | grep -q "DNS:localhost"; then
  echo "certificate present and valid for > 7 days"; exit 0
fi
umask 077
trap 'rm -f ca.key server.csr ext.cnf ca.srl' EXIT   # the CA key never survives this script, also not on an error
rm -f ca.key ca.crt
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 400 \
  -subj "/CN=Unbreakable local CA ($(date +%Y-%m-%d))" -keyout ca.key -out ca.crt \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "nameConstraints=critical,permitted;DNS:localhost,excluded;IP:0.0.0.0/0.0.0.0,excluded;IP:::/::"
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=app.localhost" \
  -keyout server.key -out server.csr
cat > ext.cnf <<EXT
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:app.localhost,DNS:auth.localhost
EXT
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 397 -sha256 \
  -extfile ext.cnf -out server.crt
openssl verify -CAfile ca.crt server.crt >/dev/null
rm -f server.csr ext.cnf ca.srl ca.key      # the CA key is never stored (the trap repeats this on an error)
# BunkerWeb runs as uid/gid 101. On a Windows bind mount (Docker Desktop) ownership is emulated: chown may not apply,
# but files there are readable for every container user, so a failing chown is not fatal.
chmod 644 server.crt ca.crt
if chown 101:101 server.key server.crt 2>/dev/null; then chmod 640 server.key
else echo "note: chown not supported on this mount (Windows?); server.key keeps the mount's permissions"; fi
echo "certificate generated (new local CA: import certs/ca.crt again if you trusted an older one)"
