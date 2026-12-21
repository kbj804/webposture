#!/bin/sh
# Self-signed RSA certificate for example.com, for the lab servers only.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$here/certs"
openssl req -x509 -newkey rsa:2048 -nodes -days 30 \
    -subj "/CN=example.com" -addext "subjectAltName=DNS:example.com" \
    -keyout "$here/certs/key.pem" -out "$here/certs/cert.pem"
chmod 644 "$here/certs/key.pem"
echo "wrote $here/certs/cert.pem and key.pem"
