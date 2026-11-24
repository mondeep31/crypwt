#!/bin/sh
# Installs the crypwt CLI from __ORIGIN__.
#   curl -fsSL __ORIGIN__/install.sh | sh
set -eu

ORIGIN="__ORIGIN__"
say() { printf '%s\n' "$*"; }
fail() { printf 'crypwt install: %s\n' "$*" >&2; exit 1; }

command -v node >/dev/null 2>&1 || fail "Node.js 22 or newer is required: https://nodejs.org"
command -v npm >/dev/null 2>&1 || fail "npm is required (it comes with Node.js)"
major=$(node -p 'process.versions.node.split(".")[0]')
[ "$major" -ge 22 ] || fail "Node.js 22 or newer is required (found $(node -v))"

if [ "$(uname -s)" = "Darwin" ] && ! xcode-select -p >/dev/null 2>&1; then
  say "Note: Touch ID unlock needs the Xcode command line tools (xcode-select --install)."
  say "Without them the CLI asks for your master password instead."
fi

say "Installing crypwt from $ORIGIN ..."
if ! npm install -g --no-fund --no-audit "$ORIGIN/cli/crypwt.tgz"; then
  fail "npm could not install globally. If it was a permissions error, run:
  npm config set prefix ~/.local && export PATH=\"\$HOME/.local/bin:\$PATH\"
and run this script again."
fi

say ""
say "Installed: $(crypwt --version 2>/dev/null || echo crypwt)"
say "Next: crypwt login   (approve it in the browser)"
