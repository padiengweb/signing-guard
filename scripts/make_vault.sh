#!/bin/bash
# Encrypt an EMPTY partition and put a signed original in it. Needs admin rights.
#   sudo scripts/make_vault.sh /dev/sdX2 vault.key signed-original/
set -euo pipefail
partition=$1 key=$2 original=$3
found=$(wipefs --no-act --noheadings "$partition")
if [ -n "$found" ]; then
  echo "$partition already holds something. Refusing to erase it." >&2
  exit 1
fi
[ -e "$key" ] || (umask 077 && head -c 64 /dev/urandom > "$key")
cryptsetup luksFormat --type luks2 --batch-mode --key-file "$key" ${VAULT_FORMAT_OPTIONS:-} "$partition"
cryptsetup open --key-file "$key" "$partition" signing-guard-setup
folder=$(mktemp -d)
trap 'umount "$folder" 2>/dev/null || true; cryptsetup close signing-guard-setup; rmdir "$folder"' EXIT
mkfs.ext4 -q /dev/mapper/signing-guard-setup
mount /dev/mapper/signing-guard-setup "$folder"
cp -r "$original"/. "$folder"/
echo "The original is on $partition, encrypted. Keep $key readable by the guard only."
