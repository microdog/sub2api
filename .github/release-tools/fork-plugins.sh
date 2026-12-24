#!/usr/bin/env bash
set +x
set -euo pipefail
umask 077

if [[ $# != 1 || -z $1 ]]; then
  echo 'Usage: bash .github/release-tools/fork-plugins.sh OUTDIR' >&2
  exit 2
fi
if [[ -z ${PLUGIN_SIGNING_KEY:-} || -z ${PLUGIN_PUBLIC_KEY:-} || ${PLUGIN_KEY_ID:-} != microdog-privacy-mask ]]; then
  echo 'Set PLUGIN_SIGNING_KEY, PLUGIN_PUBLIC_KEY and PLUGIN_KEY_ID=microdog-privacy-mask.' >&2
  exit 2
fi
for tool in go make openssl python3; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "Required tool unavailable: $tool" >&2
    exit 2
  fi
done

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
verifier="$root/.github/release-tools/fork-plugins-verify.py"
# Keep relative key paths anchored to the caller while make runs in backend.
[[ $PLUGIN_SIGNING_KEY = /* ]] || PLUGIN_SIGNING_KEY="$PWD/$PLUGIN_SIGNING_KEY"
[[ $PLUGIN_PUBLIC_KEY = /* ]] || PLUGIN_PUBLIC_KEY="$PWD/$PLUGIN_PUBLIC_KEY"
export PLUGIN_SIGNING_KEY PLUGIN_PUBLIC_KEY PLUGIN_KEY_ID
python3 "$verifier" keys

mkdir -p -- "$1"
output=$(cd -- "$1" && pwd -P)
shopt -s nullglob dotglob
entries=("$output"/*)
if (( ${#entries[@]} )); then
  echo 'Plugin output directory must be empty.' >&2
  exit 2
fi
work=$(mktemp -d "$(dirname -- "$output")/.sub2api-fork-plugins.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir "$work/packages"

for spec in native-linux-amd64 external-linux-amd64 external-linux-arm64; do
  variant=${spec%%-*}
  target=${spec#*-}
  if ! env -u MAKEFLAGS -u MFLAGS -u PLUGIN_BINARY -u PLUGIN_PACKAGE make --silent --no-print-directory \
      -C "$root/backend" -f plugins/privacy-mask/Makefile privacy-mask-package \
      "PLUGIN_BUILD_DIR=$work/build" "PLUGIN_VARIANT=$variant" "PLUGIN_TARGET=$target" \
      "PLUGIN_SIGNING_KEY=$PLUGIN_SIGNING_KEY" "PLUGIN_KEY_ID=$PLUGIN_KEY_ID" \
      >"$work/build.log" 2>&1; then
    echo "Plugin build failed for $spec." >&2
    exit 1
  fi
  mv -- "$work/build/privacy-mask-$spec.s2plugin" "$work/packages/"
done

python3 "$verifier" packages "$work/packages"
# Staging beside the destination allows an atomic rename of the verified set.
mv -T -- "$work/packages" "$output"
printf '%s\n' \
  privacy-mask-native-linux-amd64.s2plugin \
  privacy-mask-external-linux-amd64.s2plugin \
  privacy-mask-external-linux-arm64.s2plugin
