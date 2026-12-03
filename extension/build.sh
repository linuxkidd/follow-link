#!/bin/sh
# Copyright (c) 2026 Michael J. Kidd
# SPDX-License-Identifier: AGPL-3.0-only
#
# Package the extension for upload/sideloading: dist/followlink-<version>.zip
# (the same zip works for the Chrome Web Store and addons.mozilla.org).
set -e
cd "$(dirname "$0")"
version=$(sed -n 's/.*"version": *"\([^"]*\)".*/\1/p' manifest.json)
mkdir -p dist
rm -f "dist/followlink-$version.zip"
zip -q -r "dist/followlink-$version.zip" manifest.json background.js options.html options.js icons
echo "dist/followlink-$version.zip"
