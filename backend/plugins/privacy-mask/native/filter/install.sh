#!/usr/bin/env bash
set -euo pipefail

# install.sh ROOT DEVICE; invoke from backend, for example:
#   ./plugins/privacy-mask/native/filter/install.sh /opt/sub2api/privacy-mask cpu
#   ./plugins/privacy-mask/native/filter/install.sh /opt/sub2api/privacy-mask intel
# CPU and Vulkan builds can be repeated in either order into one ROOT.

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
backend=$(cd -- "$here/../../../.." && pwd)
[ "$(basename "$backend")" = backend ] || { echo "run this installer from the backend source tree" >&2; exit 2; }
[ "$#" = 2 ] || { echo "usage: install.sh ROOT cpu|nvidia|intel" >&2; exit 2; }
root=$(realpath -m -- "$1")
device=$2
for tool in cmake ninja gcc g++ curl tar sha256sum realpath sort sed; do
  command -v "$tool" >/dev/null || { echo "missing required build tool: $tool" >&2; exit 1; }
done
version_at_least() {
  [ "$(printf '%s\n' "$2" "$1" | sort -V | head -n1)" = "$2" ]
}
cmake_version=$(cmake --version | sed -n '1s/.* //p')
version_at_least "$cmake_version" 3.21 || { echo "CMake 3.21 or newer is required" >&2; exit 1; }
for compiler in gcc g++; do
  compiler_version=$($compiler -dumpfullversion -dumpversion)
  version_at_least "$compiler_version" 11 || { echo "$compiler 11 or newer is required" >&2; exit 1; }
done

PF_COMMIT=735a6c28607ee82afc3a670383f41b55266a3b9a
GGML_COMMIT=3af5f5760e19a96427f5f7a93b79cbdf3d4b265b
PF_TAR_SHA=4ca047d1c826f906eaf2a7fa71396059004389146255f29c1e64d497be243801
GGML_TAR_SHA=8fa6c36abf1456e412906c72ef82267d749e6741e39554932ffac5a6f901ad4f
VULKAN_HEADERS_SHA=437925ada160d86ed763d29dcb9318c1bb0d024d7deaf77bc7c170b8eb6b6f10
SPIRV_HEADERS_SHA=a96f8b4f2dfb18f7432e5c523e220ab0075372a9509e0c25fbff21c76af0de7c
MODEL_SHA=80efc1803eda7c095a79741d2008c07e2e0a57b01bac8825fbeb448fd097998c
MODEL="$root/filter/privacy-filter-q8.gguf"

scratch_owned=0
if [ -n "${PF_WORK:-}" ]; then
  [[ "$PF_WORK" = /* ]] || { echo "PF_WORK must be an absolute private path" >&2; exit 2; }
  work=$PF_WORK
  mkdir -m 700 -p "$work"
  chmod 700 "$work"
else
  work=$(mktemp -d "${TMPDIR:-/tmp}/sub2api-inference-pf.XXXXXXXX")
  scratch_owned=1
fi
if [ "$scratch_owned" = 1 ]; then trap 'rm -rf -- "$work"' EXIT; fi
mkdir -p "$root/filter/lib"
fetch() {
  local url=$1 out=$2 sha=$3
  if [ ! -f "$out" ] || ! echo "$sha  $out" | sha256sum -c --status; then
    rm -f "$out.part"
    curl -fsSL --retry 3 -o "$out.part" "$url"
    echo "$sha  $out.part" | sha256sum -c -
    mv "$out.part" "$out"
  fi
}
if [ ! -f "$MODEL" ]; then
  fetch "https://huggingface.co/LocalAI-io/privacy-filter-GGUF/resolve/935d86882f4b5dc6e0eef05aae48ae5ba0a82a7a/privacy-filter-q8.gguf" "$MODEL" "$MODEL_SHA"
fi
echo "$MODEL_SHA  $MODEL" | sha256sum -c - >/dev/null || { echo "privacy-filter model checksum mismatch" >&2; exit 1; }
apache_license="$work/apache-2.0.txt"
fetch "https://www.apache.org/licenses/LICENSE-2.0.txt" "$apache_license" cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30

patch_fingerprint=$(sha256sum "$here"/patches/*.patch | sha256sum | cut -d' ' -f1)
source_stamp="$PF_COMMIT $GGML_COMMIT $patch_fingerprint"
pf_tar="$work/privacy-filter-$PF_COMMIT.tar.gz"
ggml_tar="$work/ggml-$GGML_COMMIT.tar.gz"
fetch "https://codeload.github.com/localai-org/privacy-filter.cpp/tar.gz/$PF_COMMIT" "$pf_tar" "$PF_TAR_SHA"
fetch "https://codeload.github.com/ggml-org/ggml/tar.gz/$GGML_COMMIT" "$ggml_tar" "$GGML_TAR_SHA"
src="$work/privacy-filter.cpp-$PF_COMMIT"
if [ ! -f "$src/.sub2api-patched" ] || [ "$(cat "$src/.sub2api-patched")" != "$source_stamp" ]; then
  rm -rf "$src" "$work/ggml-$GGML_COMMIT"
  tar -xzf "$pf_tar" -C "$work"
  tar -xzf "$ggml_tar" -C "$work"
  rm -rf "$src/ggml"
  mv "$work/ggml-$GGML_COMMIT" "$src/ggml"
  for patch in "$here"/patches/weights-once.patch "$here"/patches/weights-paged.patch "$here"/patches/ner-cstdint.patch "$here"/patches/ggml-backend-reg.patch "$here"/patches/backend-vendor.patch "$here"/patches/pf-device-vendor.patch "$here"/patches/ner-finite.patch "$here"/patches/pf-input-limit.patch; do
    git -C "$src" apply "$patch"
  done
  printf '%s\n' "$source_stamp" > "$src/.sub2api-patched"
fi

vkargs=()
if [ "$device" != cpu ]; then
  vk="$work/vulkan"
  mkdir -p "$vk"
  vk_headers_tar="$work/vulkan-headers-1.4.309.tar.gz"
  spirv_headers_tar="$work/spirv-headers-vulkan-sdk-1.4.309.0.tar.gz"
  fetch "https://codeload.github.com/KhronosGroup/Vulkan-Headers/tar.gz/refs/tags/v1.4.309" "$vk_headers_tar" "$VULKAN_HEADERS_SHA"
  fetch "https://codeload.github.com/KhronosGroup/SPIRV-Headers/tar.gz/refs/tags/vulkan-sdk-1.4.309.0" "$spirv_headers_tar" "$SPIRV_HEADERS_SHA"
  if [ ! -f "$vk/.headers-ready" ]; then
    rm -rf "$vk/Vulkan-Headers-1.4.309" "$vk/SPIRV-Headers-vulkan-sdk-1.4.309.0" "$vk/spirv"
    tar -xzf "$vk_headers_tar" -C "$vk"
    tar -xzf "$spirv_headers_tar" -C "$vk"
    cmake -S "$vk/SPIRV-Headers-vulkan-sdk-1.4.309.0" -B "$vk/spirv-build" -G Ninja -DSPIRV_HEADERS_ENABLE_TESTS=OFF
    cmake --install "$vk/spirv-build" --prefix "$vk/spirv"
    touch "$vk/.headers-ready"
  fi
  glslc=$(command -v glslc || true)
  [ -n "$glslc" ] || { echo "GPU builds require operator-provided glslc (Vulkan 1.3 target support) on PATH" >&2; exit 1; }
  spirv_cfg=$(find "$vk/spirv" -name SPIRV-HeadersConfig.cmake -print -quit)
  [ -n "$spirv_cfg" ] || { echo "SPIRV-Headers CMake package missing" >&2; exit 1; }
  vkargs=(-DPF_VULKAN=ON -DVulkan_INCLUDE_DIR="$vk/Vulkan-Headers-1.4.309/include" -DSPIRV-Headers_DIR="$(dirname "$spirv_cfg")" -DCMAKE_CXX_STANDARD_INCLUDE_DIRECTORIES="$vk/spirv/include" -DVulkan_GLSLC_EXECUTABLE="$glslc")
fi

build="$work/build-$device"
stage="$work/stage-$device"
rm -rf "$build" "$stage"
cmake -S "$here" -B "$build" -G Ninja -DCMAKE_BUILD_TYPE=Release -DPF_SRC="$src" -DCMAKE_INSTALL_PREFIX="$stage" -DCMAKE_INSTALL_LIBDIR=filter/lib -DCMAKE_INSTALL_BINDIR=filter/lib "${vkargs[@]}"
cmake --build "$build" --parallel "$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)"
cmake --install "$build"
install -d "$root/filter/lib"
cp -a --remove-destination "$stage/filter/lib/." "$root/filter/lib/"
cp "$src/LICENSE" "$root/filter/LICENSE-privacy-filter.cpp"
cp "$src/ggml/LICENSE" "$root/filter/LICENSE-ggml"
cp "$apache_license" "$root/filter/LICENSE-model-Apache-2.0"
cat >"$root/filter/NOTICE" <<'NOTICE'
privacy-filter.cpp and ggml are MIT-licensed; their license texts are beside
these assets. Native adapter/backend code and carried patches are derived from
yetone/magpie, licensed under MIT; see LICENSE-magpie.
The model weights are pinned from LocalAI-io/privacy-filter-GGUF revision
935d86882f4b5dc6e0eef05aae48ae5ba0a82a7a and are Apache-2.0 licensed; see
LICENSE-model-Apache-2.0. The model is a quantized derivative of OpenAI's
privacy-filter model.
NOTICE
cp "$here/LICENSE-magpie" "$root/filter/LICENSE-magpie"
printf 'Installed privacy-filter native library for %s under %s/filter\n' "$device" "$root"
