#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: plugins/privacy-mask/native/filter/install.sh [--runtime-only|--weights-only] ROOT cpu|nvidia|intel
       Default builds the native runtime and installs pinned model weights.
       --runtime-only builds native libraries and installs their license notices.
       --weights-only installs verified Q8 GGUF weights and their license notice.

Runtime builds require Linux x86-64, GCC/G++ 11+, CMake 3.21+, Ninja, Git,
curl, tar and coreutils. GPU builds also need the Vulkan loader development
package and glslc with Vulkan 1.3 support. Vulkan/SPIR-V headers are pinned.
Weights-only provisioning needs Bash, curl, sha256sum, realpath and install.

Optional CMAKE_BUILD_PARALLEL_LEVEL sets a positive build concurrency (default 2),
including nested CMake builds. Each shader generator compiles one shader at a time.
Optional PF_WORK is an absolute private path for reusable verified source archives
and build files. The install root must be trusted and owned by the operator.
CPU and Vulkan runtimes can be installed into the same ROOT in either order.
EOF
}

if [[ $# == 1 && $1 == --help ]]; then usage; exit 0; fi
mode=all
case "${1:-}" in
  --runtime-only) mode=runtime; shift ;;
  --weights-only) mode=weights; shift ;;
esac
if [[ $# != 2 || -z $1 || $1 == -* || ! $2 =~ ^(cpu|nvidia|intel)$ ]]; then usage >&2; exit 2; fi
root=$(realpath -m -- "$1")
device=$2
if [[ $mode != weights ]]; then
  if [[ $(uname -s) != Linux || $(uname -m) != x86_64 ]]; then
    echo 'privacy-filter native assets require Linux x86-64' >&2; exit 2
  fi
  export CMAKE_BUILD_PARALLEL_LEVEL=${CMAKE_BUILD_PARALLEL_LEVEL:-2}
  [[ $CMAKE_BUILD_PARALLEL_LEVEL =~ ^[1-9][0-9]*$ ]] || { echo 'CMAKE_BUILD_PARALLEL_LEVEL must be a positive integer' >&2; exit 2; }
fi
if [[ -n ${PF_WORK:-} && $PF_WORK != /* ]]; then
  echo 'PF_WORK must be an absolute private path' >&2; exit 2
fi
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
if [[ $mode != weights ]]; then
  for tool in cmake ninja gcc g++ git curl tar sha256sum realpath sort sed; do
    command -v "$tool" >/dev/null || { echo "missing required build tool: $tool" >&2; exit 1; }
  done
  version_at_least() {
    [[ $(printf '%s\n' "$2" "$1" | sort -V | head -n1) == "$2" ]]
  }
  cmake_version=$(cmake --version | sed -n '1s/.* //p')
  version_at_least "$cmake_version" 3.21 || { echo 'CMake 3.21 or newer is required' >&2; exit 1; }
  for compiler in gcc g++; do
    compiler_version=$($compiler -dumpfullversion -dumpversion)
    version_at_least "$compiler_version" 11 || { echo "$compiler 11 or newer is required" >&2; exit 1; }
  done
fi

PF_COMMIT=735a6c28607ee82afc3a670383f41b55266a3b9a
GGML_COMMIT=3af5f5760e19a96427f5f7a93b79cbdf3d4b265b
PF_TAR_SHA=4ca047d1c826f906eaf2a7fa71396059004389146255f29c1e64d497be243801
GGML_TAR_SHA=8fa6c36abf1456e412906c72ef82267d749e6741e39554932ffac5a6f901ad4f
VULKAN_HEADERS_SHA=437925ada160d86ed763d29dcb9318c1bb0d024d7deaf77bc7c170b8eb6b6f10
SPIRV_HEADERS_SHA=a96f8b4f2dfb18f7432e5c523e220ab0075372a9509e0c25fbff21c76af0de7c
MODEL_SHA=80efc1803eda7c095a79741d2008c07e2e0a57b01bac8825fbeb448fd097998c
MODEL="$root/filter/privacy-filter-q8.gguf"

scratch_owned=0
if [[ -n ${PF_WORK:-} ]]; then
  work=$PF_WORK
  mkdir -m 700 -p "$work"
  chmod 700 "$work"
else
  work=$(mktemp -d "${TMPDIR:-/tmp}/sub2api-inference-pf.XXXXXXXX")
  scratch_owned=1
fi
if [[ $scratch_owned == 1 ]]; then trap 'rm -rf -- "$work"' EXIT; fi
mkdir -p "$root/filter"
fetch() {
  local url=$1 out=$2 sha=$3
  if [[ ! -f $out ]] || ! printf '%s  %s\n' "$sha" "$out" | sha256sum -c --status; then
    rm -f -- "$out.part"
    curl -q --fail --location --silent --show-error --retry 3 --connect-timeout 20 --max-time 1800 -o "$out.part" "$url"
    printf '%s  %s\n' "$sha" "$out.part" | sha256sum -c -
    chmod 0644 "$out.part"
    mv -fT -- "$out.part" "$out"
  fi
}
if [[ $mode != runtime ]]; then
  fetch "https://huggingface.co/LocalAI-io/privacy-filter-GGUF/resolve/935d86882f4b5dc6e0eef05aae48ae5ba0a82a7a/privacy-filter-q8.gguf" "$MODEL" "$MODEL_SHA"
  fetch 'https://www.apache.org/licenses/LICENSE-2.0.txt' "$root/filter/LICENSE-model-Apache-2.0" cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30
fi
if [[ $mode == weights ]]; then
  printf 'Installed verified privacy-filter weights under %s/filter\n' "$root"
  exit 0
fi

patch_fingerprint=$(sha256sum "$here"/patches/*.patch | sha256sum | cut -d' ' -f1)
source_stamp="$PF_COMMIT $GGML_COMMIT $patch_fingerprint"
pf_tar="$work/privacy-filter-$PF_COMMIT.tar.gz"
ggml_tar="$work/ggml-$GGML_COMMIT.tar.gz"
fetch "https://codeload.github.com/localai-org/privacy-filter.cpp/tar.gz/$PF_COMMIT" "$pf_tar" "$PF_TAR_SHA"
fetch "https://codeload.github.com/ggml-org/ggml/tar.gz/$GGML_COMMIT" "$ggml_tar" "$GGML_TAR_SHA"
src="$work/privacy-filter.cpp-$PF_COMMIT"
if [[ ! -f $src/.sub2api-patched ]] || [[ $(cat "$src/.sub2api-patched") != "$source_stamp" ]]; then
  rm -rf "$src" "$work/ggml-$GGML_COMMIT"
  tar -xzf "$pf_tar" -C "$work"
  tar -xzf "$ggml_tar" -C "$work"
  rm -rf "$src/ggml"
  mv "$work/ggml-$GGML_COMMIT" "$src/ggml"
  for patch in "$here"/patches/weights-once.patch "$here"/patches/weights-paged.patch "$here"/patches/ner-cstdint.patch "$here"/patches/ggml-backend-reg.patch "$here"/patches/backend-vendor.patch "$here"/patches/pf-device-vendor.patch "$here"/patches/ner-finite.patch "$here"/patches/pf-input-limit.patch "$here"/patches/independent-batch.patch "$here"/patches/vulkan-bounded-jobs.patch; do
    git -C "$src" apply "$patch"
  done
  printf '%s\n' "$source_stamp" > "$src/.sub2api-patched"
fi

vkargs=()
if [[ $device != cpu ]]; then
  vk="$work/vulkan"
  mkdir -p "$vk"
  vk_headers_tar="$work/vulkan-headers-1.4.309.tar.gz"
  spirv_headers_tar="$work/spirv-headers-vulkan-sdk-1.4.309.0.tar.gz"
  fetch 'https://codeload.github.com/KhronosGroup/Vulkan-Headers/tar.gz/refs/tags/v1.4.309' "$vk_headers_tar" "$VULKAN_HEADERS_SHA"
  fetch 'https://codeload.github.com/KhronosGroup/SPIRV-Headers/tar.gz/refs/tags/vulkan-sdk-1.4.309.0' "$spirv_headers_tar" "$SPIRV_HEADERS_SHA"
  if [[ ! -f $vk/.headers-ready ]]; then
    rm -rf "$vk/Vulkan-Headers-1.4.309" "$vk/SPIRV-Headers-vulkan-sdk-1.4.309.0" "$vk/spirv" "$vk/spirv-build"
    tar -xzf "$vk_headers_tar" -C "$vk"
    tar -xzf "$spirv_headers_tar" -C "$vk"
    cmake -S "$vk/SPIRV-Headers-vulkan-sdk-1.4.309.0" -B "$vk/spirv-build" -G Ninja -DSPIRV_HEADERS_ENABLE_TESTS=OFF
    cmake --install "$vk/spirv-build" --prefix "$vk/spirv"
    touch "$vk/.headers-ready"
  fi
  glslc=$(command -v glslc || true)
  [[ -n $glslc ]] || { echo 'GPU builds require glslc with Vulkan 1.3 target support on PATH' >&2; exit 1; }
  spirv_cfg=$(find "$vk/spirv" -name SPIRV-HeadersConfig.cmake -print -quit)
  [[ -n $spirv_cfg ]] || { echo 'SPIRV-Headers CMake package missing' >&2; exit 1; }
  vkargs=(-DPF_VULKAN=ON -DVulkan_INCLUDE_DIR="$vk/Vulkan-Headers-1.4.309/include" -DSPIRV-Headers_DIR="$(dirname "$spirv_cfg")" -DCMAKE_CXX_STANDARD_INCLUDE_DIRECTORIES="$vk/spirv/include" -DVulkan_GLSLC_EXECUTABLE="$glslc")
fi

build="$work/build-$device"
stage="$work/stage-$device"
rm -rf "$build" "$stage"
cmake -S "$here" -B "$build" -G Ninja -DCMAKE_BUILD_TYPE=Release -DPF_SRC="$src" -DCMAKE_INSTALL_PREFIX="$stage" -DCMAKE_INSTALL_LIBDIR=filter/lib -DCMAKE_INSTALL_BINDIR=filter/lib "${vkargs[@]}"
cmake --build "$build" --parallel "$CMAKE_BUILD_PARALLEL_LEVEL"
cmake --install "$build"
install -d "$root/filter/lib"
cp -a --remove-destination "$stage/filter/lib/"*.so* "$root/filter/lib/"
cp "$src/LICENSE" "$root/filter/LICENSE-privacy-filter.cpp"
cp "$src/ggml/LICENSE" "$root/filter/LICENSE-ggml"
cat >"$root/filter/NOTICE" <<'NOTICE'
privacy-filter.cpp and ggml are MIT-licensed; their license texts are beside
these assets. Native adapter/backend code and carried patches are derived from
yetone/magpie, licensed under MIT; see LICENSE-magpie.
Separately provisioned model weights are pinned from LocalAI-io/privacy-filter-GGUF
revision 935d86882f4b5dc6e0eef05aae48ae5ba0a82a7a under Apache-2.0. Their
LICENSE-model-Apache-2.0 accompanies the weights. The model is a quantized
derivative of OpenAI's privacy-filter model.
NOTICE
cp "$here/LICENSE-magpie" "$root/filter/LICENSE-magpie"
if [[ $device != cpu ]]; then
  cp "$vk/Vulkan-Headers-1.4.309/LICENSE.md" "$root/filter/LICENSE-Vulkan-Headers"
  cp "$vk/Vulkan-Headers-1.4.309/LICENSES/Apache-2.0.txt" "$root/filter/LICENSE-Vulkan-Headers-Apache-2.0"
  cp "$vk/Vulkan-Headers-1.4.309/LICENSES/MIT.txt" "$root/filter/LICENSE-Vulkan-Headers-MIT"
  cp "$vk/SPIRV-Headers-vulkan-sdk-1.4.309.0/LICENSE" "$root/filter/LICENSE-SPIRV-Headers"
fi
printf 'Installed privacy-filter native library for %s under %s/filter\n' "$device" "$root"
