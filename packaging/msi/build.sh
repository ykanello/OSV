#!/bin/sh
# Build dist/ocspy-agent-VERSION.msi on Linux (needs wixl from msitools: apt install wixl)
set -eu
cd "$(dirname "$0")/../.."
v=$(sed -n 's/^__version__ = "\(.*\)"/\1/p' ocspy/__init__.py)
mkdir -p dist
sed -e "s|@VERSION@|$v|g" -e "s|@SRC@|$PWD|g" packaging/msi/ocspy-agent.wxs > dist/ocspy-agent.wxs
wixl -v -a x64 -o "dist/ocspy-agent-$v.msi" dist/ocspy-agent.wxs
rm -f dist/ocspy-agent.wxs
( cd dist && sha256sum "ocspy-agent-$v.msi" >> SHA256SUMS && sort -u -o SHA256SUMS SHA256SUMS )
echo "built dist/ocspy-agent-$v.msi"
