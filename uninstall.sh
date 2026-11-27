#!/bin/sh
# Remove lgtv from ~/.local/bin. Pass --purge to also delete saved TVs and pairing keys.
set -e
bin="${PREFIX:-$HOME/.local}/bin"
target="$bin/lgtv"
config="${XDG_CONFIG_HOME:-$HOME/.config}/lgtv"

if [ -L "$target" ] || [ -e "$target" ]; then
    rm -f "$target"
    echo "Removed $target"
else
    echo "lgtv is not installed in $bin"
fi

if [ "$1" = "--purge" ]; then
    if [ -d "$config" ]; then
        rm -rf "$config"
        echo "Removed $config (TV pairings deleted)"
    fi
elif [ -d "$config" ]; then
    echo "Kept $config (pairing keys); run with --purge to delete it"
fi
