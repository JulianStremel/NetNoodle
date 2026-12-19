#!/bin/sh
# Creates the offline release key for agent self-update (D-076).
# Run once on a trusted machine. Then:
#   1. GitHub: Settings > Secrets and variables > Actions
#      - secret   NN_RELEASE_SIGNING_KEY = the whole content of nn-release-key.pem
#      - variable NN_RELEASE_PUBKEY      = the base64 line printed below
#   2. Keep nn-release-key.pem offline (password manager), then delete it here.
# Agents check SHA256SUMS of a release with the public key that is built
# into them; a new key needs one reinstall of every agent.
set -eu
umask 077
out=${1:-nn-release-key.pem}
[ ! -e "$out" ] || { echo "$out exists" >&2; exit 1; }
openssl genpkey -algorithm ed25519 -out "$out"
printf 'NN_RELEASE_PUBKEY=%s\n' "$(openssl pkey -in "$out" -pubout -outform DER | tail -c 32 | base64)"
