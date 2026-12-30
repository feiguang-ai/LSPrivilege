#!/bin/sh
set -eu
exec "$(dirname "$0")/build.sh" \
    "6.18.21-android17-5-gc3cd730ba182-abogki584816548-4k" "$@"
