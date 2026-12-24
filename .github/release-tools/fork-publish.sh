#!/usr/bin/env bash
set -euo pipefail
out=$RUNNER_TEMP/release
cp deploy/privacy-mask-publisher.pub LICENSE COPYING backend/pkg/masking/LICENSE.magpie "$out/"
cd "$out"
for name in sub2api sub2api-privacy-inference{,-nvidia,-intel}; do
  ref=$(<"$RUNNER_TEMP/digests/$name.digest")
  [[ $ref =~ ^ghcr.io/microdog/$name@sha256:[0-9a-f]{64}$ ]] || exit 1
  echo "$ref"
done > images.txt
sha256sum ./*.s2plugin images.txt privacy-mask-publisher.pub LICENSE COPYING LICENSE.magpie > checksums.txt
source_url=https://github.com/$GITHUB_REPOSITORY/tree/$RELEASE_SHA
cat > "$RUNNER_TEMP/notes.md" <<EOF
Independent microdog build based on [Sub2API v${VERSION%-r*}](https://github.com/Wei-Shaw/sub2api/releases/tag/v${VERSION%-r*}). [Corresponding source, changes and build instructions]($source_url).

Gateway (Linux amd64 and arm64): \`docker pull ghcr.io/microdog/sub2api:$VERSION\`.
Upgrade or roll back by changing the image, not by replacing the running binary.

For the Alpine gateway, install the signed External plugin matching your architecture. Native requires glibc on Linux amd64. The separate CPU, NVIDIA and Intel x86-64 inference workers require operator-provided weights. See the [deployment instructions]($source_url/backend/plugins/privacy-mask/README.md) and [publisher key]($source_url/deploy/privacy-mask-publisher.pub).

Immutable references for this release:

\`\`\`
$(cat images.txt)
\`\`\`
EOF
# Do not promote a stale or superseded tag. Pushing versioned images alone
# never changes the version selected by existing latest deployments.
[[ $(gh api "repos/$GITHUB_REPOSITORY/commits/fork" --jq .sha) == "$RELEASE_SHA" ]]
printf '%s' "$GH_TOKEN" | docker login ghcr.io -u "$GITHUB_ACTOR" --password-stdin
# A failed upload leaves a draft. Published files are never edited; on a
# retry, verify every byte before resuming the idempotent latest promotion.
releases="repos/$GITHUB_REPOSITORY/releases"
release_id() {
  gh api --paginate "$releases?per_page=100" --jq ".[] | select(.tag_name == \"$GITHUB_REF_NAME\") | .id"
}
id=$(release_id)
if [[ -z $id ]]; then
  gh release create "$GITHUB_REF_NAME" --repo "$GITHUB_REPOSITORY" --verify-tag --draft \
    --title "Sub2API · microdog $VERSION" --notes-file "$RUNNER_TEMP/notes.md"
  id=$(release_id)
fi
[[ $id =~ ^[0-9]+$ ]]
draft=$(gh api "$releases/$id" --jq '.draft')
if [[ $draft == true ]]; then
  gh release upload "$GITHUB_REF_NAME" --repo "$GITHUB_REPOSITORY" --clobber ./*
fi
export LC_ALL=C
sha256sum -- * | sort > "$RUNNER_TEMP/expected-assets"
gh api "$releases/$id/assets?per_page=100" --jq '.[] | (.digest | ltrimstr("sha256:")) + "  " + .name' \
  | sort > "$RUNNER_TEMP/published-assets"
diff -u "$RUNNER_TEMP/expected-assets" "$RUNNER_TEMP/published-assets"
if [[ $draft == true ]]; then
  gh release edit "$GITHUB_REF_NAME" --repo "$GITHUB_REPOSITORY" --draft=false --latest
fi
[[ $(gh api "$releases/latest" --jq '.id') == "$id" ]]
while read -r ref; do
  docker buildx imagetools create --prefer-index=false --tag "${ref%@*}:latest" "$ref"
done < images.txt
