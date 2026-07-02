#!/usr/bin/env bash
# One-time setup: create empty repo at https://github.com/new named eigenda-security-research
set -euo pipefail

REPO="${1:-Tejanadh/eigenda-security-research}"
DIR="$(cd "$(dirname "$0")" && pwd)"

cd "$DIR"
git remote remove origin 2>/dev/null || true
git remote add origin "git@github.com:${REPO}.git"

echo "Pushing to git@github.com:${REPO}.git ..."
git push -u origin main

echo "Done: https://github.com/${REPO}"