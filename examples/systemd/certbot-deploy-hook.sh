#!/bin/sh
# Copy a renewed certificate to where walnut-server can read it, and reload.
# certbot sets RENEWED_LINEAGE to the directory of the certificate.
set -eu

target=/etc/walnut-dns/tls
install -d -m 750 -g walnut-dns "$target"
install -m 640 -g walnut-dns \
    "$RENEWED_LINEAGE/fullchain.pem" "$RENEWED_LINEAGE/privkey.pem" "$target/"

# Does nothing if the server is not running.
systemctl try-reload-or-restart walnut-dns.service
