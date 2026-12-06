#!/usr/bin/env bash
set -euo pipefail

msg() { printf ':: %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null; }
as_root() { if (( EUID == 0 )); then "$@"; else sudo "$@"; fi; }

install_packages() {
  msg "Installing system packages: $*"
  if have apt-get; then
    as_root apt-get update -qq
    as_root env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "$@"
  elif have dnf; then
    as_root dnf install -y "$@"
  elif have yum; then
    as_root yum install -y "$@"
  else
    die "Install these packages and rerun setup: $*"
  fi
}

fetch() {
  curl --proto '=https' --proto-redir '=https' -fsSL --retry 2 --connect-timeout 15 --max-time 300 "$@"
}

verified_download() {
  local url=$1 sum=$2 file=$3
  fetch -o "$file" "$url" && printf '%s  %s\n' "$sum" "$file" | sha256sum --status -c -
}

go_at_least() {
  local required="go$1" installed
  installed=$(GOTOOLCHAIN=local go env GOVERSION 2>/dev/null) || return 1
  [[ $installed =~ ^go[0-9]+\.[0-9]+\.[0-9]+$ ]] &&
    [[ $(printf '%s\n' "$required" "$installed" | LC_ALL=C sort -V | tail -n 1) == "$installed" ]]
}

setup_go() {
  local required=$1 sum archive
  go_at_least "$required" && return 0
  [[ $required == 1.27.4 ]] || die "No Go download pinned for $required; install Go $required or newer."
  case $arch in
    amd64) sum=7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840 ;;
    arm64) sum=3392582988a273a87ab5043ee1b2c9c17a2c3c00580bf9326c47a2e0aaaeac92 ;;
  esac
  archive="go$required.linux-$arch.tar.gz"
  msg "Downloading Go $required"
  if ! verified_download "https://go.dev/dl/$archive" "$sum" "$tmp/go.tar.gz"; then
    msg 'Official Go download unavailable or checksum failed; trying the mirror with the same checksum'
    verified_download "https://mirrors.aliyun.com/golang/$archive" "$sum" "$tmp/go.tar.gz" ||
      die "Could not download and verify Go $required. Install it manually and rerun setup."
  fi
  tar -xzf "$tmp/go.tar.gz" -C "$tmp"
  unset GOROOT
  export PATH="$tmp/go/bin:$PATH"
  go_at_least "$required" || die "Go $required failed to start."
}

node_ready() {
  local version
  version=$(node --version 2>/dev/null) && [[ $version =~ ^v([0-9]+)\. ]] &&
    (( BASH_REMATCH[1] >= 22 )) && npm --version >/dev/null 2>&1
}

setup_node() {
  local node_arch=$arch sum file version
  node_ready && return 0
  [[ $arch != amd64 ]] || node_arch=x64
  local base=https://nodejs.org/dist/latest-v24.x
  msg 'Downloading Node.js 24 LTS and npm'
  fetch -o "$tmp/node-checksums" "$base/SHASUMS256.txt" || die 'Could not download Node.js checksums.'
  read -r sum file < <(awk -v cpu="$node_arch" '$2 ~ ("^node-v24\\.[0-9]+\\.[0-9]+-linux-" cpu "\\.tar\\.gz$") {print $1, $2; exit}' "$tmp/node-checksums") ||
    die 'Could not find a Node.js archive for this CPU.'
  [[ $sum =~ ^[a-f0-9]{64}$ ]] || die 'Invalid Node.js checksum.'
  version=${file%-linux-*}
  verified_download "https://nodejs.org/dist/${version#node-}/$file" "$sum" "$tmp/node.tar.gz" ||
    die 'Could not download and verify Node.js.'
  mkdir "$tmp/node"
  tar -xzf "$tmp/node.tar.gz" -C "$tmp/node" --strip-components=1
  export PATH="$tmp/node/bin:$PATH"
  node_ready || die 'Node.js failed to start. Install Node.js 22+ and npm or use a newer Linux distribution.'
}

main() {
  if [[ ${1:-} == --help ]]; then
    printf '%s\n' 'Usage: bash setup.sh' 'Installs build tools as needed, builds UDNS, and runs the interactive installer.'
    return
  fi
  (( $# == 0 )) || die 'Usage: bash setup.sh'
  [[ $(uname -s) == Linux && -d /run/systemd/system ]] || die 'UDNS needs Linux with systemd.'
  case "$(uname -m)" in
    x86_64|amd64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    *) die "Unsupported CPU: $(uname -m)" ;;
  esac
  [[ -t 0 && -t 1 ]] || die 'Run setup.sh in a terminal: installation asks setup questions.'
  if (( EUID != 0 )); then
    have sudo || die 'Install sudo or run as root.'
    sudo -v
  fi

  local source_dir tool required cache_dir
  local -a packages=()
  source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
  for tool in git curl tar gzip; do
    have "$tool" || packages+=("$tool")
  done
  have sha256sum || packages+=(coreutils)
  have awk || packages+=(gawk)
  if ! have ip || ! have ss; then
    if have apt-get; then packages+=(iproute2); else packages+=(iproute); fi
  fi
  [[ -s /etc/ssl/certs/ca-certificates.crt || -s /etc/pki/tls/certs/ca-bundle.crt ]] || packages+=(ca-certificates)
  if (( ${#packages[@]} )); then install_packages "${packages[@]}"; fi

  cache_dir=${XDG_CACHE_HOME:-$HOME/.cache}
  mkdir -p -- "$cache_dir"
  tmp=$(mktemp -d -- "$cache_dir/udns-setup.XXXXXXXX")
  trap 'rm -rf -- "$tmp"' EXIT
  if [[ ! -f $source_dir/go.mod || ! -f $source_dir/build.sh || ! -f $source_dir/install.sh ]]; then
    msg 'Cloning UDNS'
    git clone --depth 1 https://github.com/UDPING/UDNS.git "$tmp/UDNS"
    source_dir="$tmp/UDNS"
  fi
  cd -- "$source_dir"
  required=$(awk '$1 == "go" { print $2; exit }' go.mod)
  [[ -n $required ]] || die 'Could not determine the required Go version.'
  setup_go "$required"
  setup_node
  GOTOOLCHAIN=local GOPROXY="${GOPROXY:-https://proxy.golang.org|https://goproxy.cn|https://mirrors.aliyun.com/goproxy|direct}" \
    bash build.sh --local "$arch"
  as_root env "UDNS_BIN=$PWD/dist/udns-linux-$arch" bash install.sh
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then main "$@"; fi
