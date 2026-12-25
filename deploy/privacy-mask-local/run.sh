#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)

(cd "$root/backend" && make -f plugins/privacy-mask/Makefile privacy-mask-package-dev PLUGIN_VARIANT=external)

cd "$root/deploy"
exec docker compose -f docker-compose.dev.yml -f docker-compose.privacy-mask.yml up --build "$@"
