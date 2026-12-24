#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: plugins/privacy-mask/native/guard/install.sh [--runtime-only|--weights-only] ROOT cpu|nvidia|intel
       Default installs both pinned weights and one device runtime under ROOT/guard.
       --runtime-only installs native libraries and their license notices.
       --weights-only installs verified model files, tokenizer and model license.
       The same ROOT can hold all three devices. No Python or system installation.

Runtime provisioning requires Linux x86-64 with glibc 2.28+ and libstdc++
providing GLIBCXX_3.4.22. Weights-only provisioning needs Bash, curl, sha256sum,
realpath and install. Runtime provisioning also needs tar and (for Intel) unzip.
Own the trusted ROOT.
  cpu:    CPU ONNX Runtime with runtime instruction dispatch. No GPU libraries.
          A configured thread count is capped by GOMAXPROCS; the automatic
          default is half of GOMAXPROCS, clamped to 1–4.
  nvidia: NVIDIA driver compatible with CUDA 13; visible compute device 0;
          CUDA 13 runtime (cudart, cuBLAS, cuRAND) and cuDNN 9 available to the
          dynamic loader. Driver/runtime libraries are not installed here.
  intel:  Intel integrated GPU (GPU.0), Intel NEO OpenCL ICD and ICD loader
          (libOpenCL.so.1), functional i915/xe driver, access to its render node.
          Vulkan alone is not sufficient. Driver libraries are not installed.

Optional: PRIVACY_GUARD_DOWNLOAD_CACHE is a trusted read-only directory of
previously downloaded files; every reused artifact is checked against its pin.
EOF
}

if [[ $# == 1 && $1 == --help ]]; then usage; exit 0; fi
mode=all
case "${1:-}" in
  --runtime-only) mode=runtime; shift ;;
  --weights-only) mode=weights; shift ;;
esac
if [[ $# != 2 || -z $1 || $1 == -* || ! $2 =~ ^(cpu|nvidia|intel)$ ]]; then usage >&2; exit 2; fi
if [[ $mode != weights && ( $(uname -s) != Linux || $(uname -m) != x86_64 ) ]]; then
  echo 'AstrLink Guard native assets require Linux x86-64' >&2; exit 2
fi
root=$(realpath -m -- "$1")/guard
device=$2
cache=${PRIVACY_GUARD_DOWNLOAD_CACHE:-}
scratch=$(mktemp -d)
stage=
trap 'rm -rf -- "$scratch"; if [[ -n $stage ]]; then rm -rf -- "$stage"; fi' EXIT
mkdir -p -- "$root"
stage=$(mktemp -d "$root/.install.XXXXXXXX")

valid() { [[ -f $1 ]] && printf '%s  %s\n' "$2" "$1" | sha256sum --check --status; }

fetch() {
  local name=$1 url=$2 digest=$3
  if [[ -n $cache && -f $cache/$name ]]; then
    cp -- "$cache/$name" "$scratch/$name"
  else
    curl -q --fail --location --silent --show-error --retry 2 --connect-timeout 20 --max-time 600 \
      "$url" -o "$scratch/$name"
  fi
  if ! valid "$scratch/$name" "$digest"; then
    echo "Invalid checksum for $name" >&2; exit 1
  fi
}

model_base=https://huggingface.co/QuantumNous/astrlink-guard/resolve/7216b6a3b897ef903d4b1ba367ae6fb95b0fa5e4
model_asset() {
  local path=$1 digest=$2 kind=${3:-${1##*/}}
  if ! valid "$root/$kind" "$digest"; then
    fetch "$kind" "$model_base/$path?download=true" "$digest"
    install -m 0644 -- "$scratch/$kind" "$stage/$kind"
    mv -fT -- "$stage/$kind" "$root/$kind"
  fi
}
if [[ $mode != runtime ]]; then
  model_asset int8/tokenizer.json 0cf3b235ef125658015a6c8026a5fe6f28088bf825101a990ec18a10200feef4
  model_asset LICENSE c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4 astrlink-LICENSE
  if [[ $device == cpu ]]; then
    model_asset int8/model_int8.onnx 0a070d3113615e33ba3b84d6bd486f663a377c04c4b056e7381732179f51832a
    model_asset int8/model_int8.onnx_data 0ba34216ceead01e0ae2dfd8e46d52b67e7aee80b04f722d9b758613a91c0067
  else
    model_asset fp16/model_fp16_static512.onnx ade35d3d5dbec10860d3cea5b25ad0facb27fa59c0e6547d91598afaa0012af6
  fi
fi
if [[ $mode == weights ]]; then
  printf 'Installed verified AstrLink Guard weights (%s) under %s\n' "$device" "$root"
  exit 0
fi
mkdir -p -- "$root/$device"

case "$device" in
  cpu|nvidia)
    version=1.32.0
    release=https://github.com/microsoft/onnxruntime/releases/download/v$version
    libs=(libonnxruntime.so.$version)
    if [[ $device == cpu ]]; then
      archive=onnxruntime-linux-x64-$version
      digest=bb169b7e374731730d2ae406fb39de7be4b315f413a9132efe896261c31bb503
    else
      archive=onnxruntime-linux-x64-gpu_cuda13-$version
      digest=f7f4bdaa2db5edd0652e9c205f2cba18317f74af3bf2fdeefa34b5af160f10f0
      libs+=(libonnxruntime_providers_shared.so libonnxruntime_providers_cuda.so)
    fi
    fetch "ort-$device.tgz" "$release/$archive.tgz" "$digest"
    members=("$archive/LICENSE" "$archive/ThirdPartyNotices.txt")
    for f in "${libs[@]}"; do members+=("$archive/lib/$f"); done
    tar -xzf "$scratch/ort-$device.tgz" -C "$scratch" -- "${members[@]}"
    install -m 0644 -- "$scratch/$archive/"{LICENSE,ThirdPartyNotices.txt} "$stage"
    for f in "${libs[@]}"; do install -m 0755 -- "$scratch/$archive/lib/$f" "$stage"; done
    ;;
  intel)
    url=https://files.pythonhosted.org/packages/19/35/b3a6b418e0fc496efb6d654b381d7da4b5b67f710630dcbea75609479f25/openvino-2026.2.0-21903-cp311-cp311-manylinux_2_28_x86_64.whl
    fetch openvino.whl "$url" 90adabc9a46aaa5c052e8ac2bd10a017ff361ef5f68647d02f4ab8a5e54610e7
    libs=(libopenvino_c.so.2620 libopenvino.so.2620 libopenvino_intel_gpu_plugin.so libopenvino_onnx_frontend.so.2620 libtbb.so.12)
    for f in "${libs[@]}"; do
      unzip -p "$scratch/openvino.whl" "openvino/libs/$f" >"$stage/$f"
      chmod 0755 -- "$stage/$f"
    done
    for f in LICENSE licensing/{onednn_third-party-programs,onetbb_third-party-programs,runtime-third-party-programs}.txt; do
      unzip -p "$scratch/openvino.whl" "openvino-2026.2.0.dist-info/licenses/$f" >"$stage/${f##*/}"
      chmod 0644 -- "$stage/${f##*/}"
    done
    ;;
esac

for f in "$stage/"*; do mv -fT -- "$f" "$root/$device/${f##*/}"; done
printf 'Installed AstrLink Guard (%s) under %s\n' "$device" "$root"
