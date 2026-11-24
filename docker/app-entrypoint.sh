#!/bin/sh
set -eu

install -d -m 700 "$HOME/.ssh"
find "$HOME/.ssh" -maxdepth 1 -type f -delete
for file in /ssh-config/*; do
    [ -f "$file" ] || continue
    install -m 600 "$file" "$HOME/.ssh/"
done

exec "$@"
