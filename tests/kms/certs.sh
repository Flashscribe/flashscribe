#!/usr/bin/env bash
# A CA, a server certificate for 127.0.0.1 and a client certificate (P-256)
# in DIR; prints the client's KES identity (SHA-256 of its public key).
#   tests/kms/certs.sh DIR
set -euo pipefail
c=$1
mkdir -p "$c"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=ca \
  -keyout "$c/ca.key" -out "$c/ca.crt" 2>/dev/null
for n in server client; do
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$n" \
    -keyout "$c/$n.key" -out "$c/$n.csr" 2>/dev/null
  printf 'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=%s\n' \
    "$([ "$n" = server ] && echo serverAuth || echo clientAuth)" > "$c/$n.ext"
  openssl x509 -req -in "$c/$n.csr" -CA "$c/ca.crt" -CAkey "$c/ca.key" -CAcreateserial \
    -days 2 -extfile "$c/$n.ext" -out "$c/$n.crt" 2>/dev/null
done
openssl x509 -in "$c/client.crt" -pubkey -noout | openssl pkey -pubin -outform der | sha256sum | cut -d' ' -f1
