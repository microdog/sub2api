#!/usr/bin/env bash
set -euo pipefail
out=$RUNNER_TEMP/release
cp deploy/privacy-mask-publisher.pub LICENSE COPYING backend/pkg/masking/LICENSE.{magpie,bip39} "$out/"
cd "$out"
for name in sub2api sub2api-privacy-inference{,-nvidia,-intel}; do
  ref=$(<"$RUNNER_TEMP/digests/$name.digest")
  [[ $ref =~ ^ghcr.io/microdog/$name@sha256:[0-9a-f]{64}$ ]] || exit 1
  echo "$ref"
done > images.txt
sha256sum ./*.s2plugin images.txt privacy-mask-publisher.pub LICENSE COPYING LICENSE.magpie LICENSE.bip39 > checksums.txt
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
release=$(gh api --paginate "$releases?per_page=100" --jq ".[] | select(.tag_name == \"$GITHUB_REF_NAME\")")
if [[ -z $release ]]; then
  # GitHub can return a stale list immediately after creation. The POST
  # response identifies the draft even before it is discoverable by tag.
  [[ $(gh api "repos/$GITHUB_REPOSITORY/commits/$GITHUB_REF_NAME" --jq .sha) == "$RELEASE_SHA" ]]
  release=$(gh api -X POST "$releases" -f tag_name="$GITHUB_REF_NAME" -f target_commitish="$RELEASE_SHA" \
    -F draft=true -f name="Sub2API · microdog $VERSION" -F body=@"$RUNNER_TEMP/notes.md")
fi
id=$(jq -er '.id | numbers' <<< "$release")
draft=$(jq -r '.draft' <<< "$release")
if [[ $draft == true ]]; then
  for file in *; do
    [[ $file =~ ^[A-Za-z0-9.-]+$ ]]
    previous=$(jq -r --arg file "$file" '.assets[] | select(.name == $file) | if .state == "uploaded" then "complete" else .id end' <<< "$release")
    # Completed uploads are checked against the local digest below. Delete
    # only a matching incomplete upload left on this draft by a failed POST.
    if [[ $previous == complete ]]; then continue; fi
    if [[ -n $previous ]]; then
      [[ $previous =~ ^[0-9]+$ ]]
      gh api -X DELETE "$releases/assets/$previous" --silent
    fi
    printf 'Authorization: Bearer %s\n' "$GH_TOKEN" | curl -q -fsS -o /dev/null --header @- \
      -H 'Content-Type: application/octet-stream' -X POST --upload-file "$file" \
      "https://uploads.github.com/$releases/$id/assets?name=$file"
  done
fi
export LC_ALL=C
sha256sum -- * | sort > "$RUNNER_TEMP/expected-assets"
gh api "$releases/$id/assets?per_page=100" --jq '.[] | (.digest | ltrimstr("sha256:")) + "  " + .name' \
  | sort > "$RUNNER_TEMP/published-assets"
diff -u "$RUNNER_TEMP/expected-assets" "$RUNNER_TEMP/published-assets"
if [[ $draft == true ]]; then
  gh api -X PATCH "$releases/$id" -F draft=false -f make_latest=true --silent
fi
[[ $(gh api "$releases/latest" --jq '.id') == "$id" ]]
while read -r ref; do
  docker buildx imagetools create --prefer-index=false --tag "${ref%@*}:latest" "$ref"
done < images.txt
