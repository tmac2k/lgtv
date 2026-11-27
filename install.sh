#!/bin/sh
# Install lgtv into ~/.local/bin as a symlink to this checkout.
set -e
here=$(cd "$(dirname "$0")" && pwd)
bin="${PREFIX:-$HOME/.local}/bin"
target="$bin/lgtv"

command -v python3 >/dev/null || { echo "lgtv needs python3" >&2; exit 1; }
mkdir -p "$bin"
chmod +x "$here/lgtv.py"

# Keep any existing non-symlink copy instead of overwriting it.
if [ -e "$target" ] && [ ! -L "$target" ]; then
    mv "$target" "$target.bak"
    echo "Moved existing $target to $target.bak"
fi
ln -sf "$here/lgtv.py" "$target"
echo "Installed lgtv -> $target"

case ":$PATH:" in
    *":$bin:"*) ;;
    *) echo "Note: $bin is not on your PATH" ;;
esac
