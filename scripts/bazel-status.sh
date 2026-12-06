#!/bin/sh
set -eu
rev=$(python3 -c 'import json; print(json.load(open("upstream.json"))["revision"][:12])')
head=$(git rev-parse --short=12 HEAD)
if ! git diff --quiet HEAD --; then
    head="${head}-dirty"
fi
echo "STABLE_MIHOMO_VERSION alpha-smart-${rev}-native-${head}"
