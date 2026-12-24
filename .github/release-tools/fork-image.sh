#!/usr/bin/env bash
# GHA hands off an OCI directory, never a mutable Docker tag, between jobs.
set -euo pipefail
image=ghcr.io/microdog/${IMAGE:?Missing package name}
layout=oci:$RUNNER_TEMP/oci
case $IMAGE in
  sub2api) platforms=linux/amd64,linux/arm64 ;;
  sub2api-privacy-inference|sub2api-privacy-inference-nvidia|sub2api-privacy-inference-intel) platforms=linux/amd64 ;;
  *) echo 'Unexpected package' >&2; exit 1 ;;
esac
if ! command -v skopeo >/dev/null; then
  sudo apt-get update -qq
  sudo apt-get install -y --no-install-recommends skopeo
fi
verify() {
  local src=$1 arch
  for arch in ${platforms//,/ }; do
    skopeo --override-arch "${arch#linux/}" inspect --config "$src" | jq -e \
      --arg arch "$arch" --arg version "$VERSION" --arg sha "$RELEASE_SHA" '
        (.os + "/" + .architecture == $arch) and
        (.config.Labels["org.opencontainers.image.source"] == "https://github.com/microdog/sub2api") and
        (.config.Labels["org.opencontainers.image.version"] == $version) and
        (.config.Labels["io.microdog.sub2api.upstream-version"] == ($version | split("-r")[0])) and
        (.config.Labels["org.opencontainers.image.revision"] == $sha)' >/dev/null
  done
}
case $1 in
  build)
    if [[ $IMAGE == sub2api ]]; then
      args=(--file Dockerfile --build-arg "BUILD_TYPE=microdog-$REVISION" --build-arg "VERSION=$BASE"
        --build-arg "COMMIT=$RELEASE_SHA" --build-arg 'GOPROXY=https://proxy.golang.org,direct' --build-arg GOSUMDB=sum.golang.org)
    else
      device=${IMAGE#sub2api-privacy-inference}
      device=${device#-}
      device=${device:-cpu}
      args=(--file backend/plugins/privacy-mask/Dockerfile.inference --target "$device" --build-arg "DEVICE=$device")
    fi
    docker buildx build "${args[@]}" --platform "$platforms" --provenance=false \
      --label "org.opencontainers.image.version=$VERSION" --label "org.opencontainers.image.revision=$RELEASE_SHA" \
      --label 'org.opencontainers.image.source=https://github.com/microdog/sub2api' \
      --label 'org.opencontainers.image.licenses=LGPL-3.0-only' --label 'maintainer=microdog' \
      --label "io.microdog.sub2api.upstream-version=$BASE" \
      --output "type=oci,tar=false,dest=$RUNNER_TEMP/oci" .
    verify "$layout"
    skopeo inspect --raw "$layout" | sha256sum
    ;;
  publish)
    verify "$layout"
    printf '%s' "$GH_TOKEN" | skopeo login ghcr.io -u "$GITHUB_ACTOR" --password-stdin
    dest="docker://$image:$VERSION"
    digest=$(skopeo inspect --raw "$layout" | sha256sum | cut -d' ' -f1)
    # Only a definite absence authorizes a write. Never interpret auth,
    # throttling or network failures as an empty repository.
    if skopeo inspect --raw "$dest" >"$RUNNER_TEMP/current" 2>"$RUNNER_TEMP/inspect.err"; then
      if [[ $(sha256sum <"$RUNNER_TEMP/current" | cut -d' ' -f1) != "$digest" ]]; then
        echo "::error::$image:$VERSION already has a different digest; use a new revision" >&2
        exit 1
      fi
    elif grep -Eiq 'manifest[ _]unknown|name[ _]unknown' "$RUNNER_TEMP/inspect.err"; then
      skopeo copy --all --preserve-digests "$layout" "$dest"
    else
      cat "$RUNNER_TEMP/inspect.err" >&2
      exit 1
    fi
    verify "$dest"
    [[ $(skopeo inspect --raw "$dest" | sha256sum | cut -d' ' -f1) == "$digest" ]]
    printf '%s@sha256:%s\n' "$image" "$digest" > "$RUNNER_TEMP/$IMAGE.digest"
    ;;
  *) exit 2 ;;
esac
