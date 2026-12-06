#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"

if [[ ${1:-} == --help ]]; then
  printf '%s\n' 'Usage: bash setup.sh' 'Builds and installs UDNS on a Linux server with systemd.'
  exit 0
fi
if (( $# )); then
  printf '%s\n' 'Usage: bash setup.sh' >&2
  exit 1
fi
if [[ $(uname -s) != Linux || ! -d /run/systemd/system ]]; then
  printf '%s\n' 'UDNS needs Linux with systemd.' >&2
  exit 1
fi
case "$(uname -m)" in
  x86_64|amd64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) printf 'Unsupported CPU: %s\n' "$(uname -m)" >&2; exit 1 ;;
esac
if [[ ! -t 0 || ! -t 1 ]]; then
  printf '%s\n' 'Run setup.sh in a terminal: installation asks setup questions.' >&2
  exit 1
fi
sudo_cmd=()
if (( EUID != 0 )); then
  command -v sudo >/dev/null || { printf '%s\n' 'Install sudo or run as root.' >&2; exit 1; }
  sudo_cmd=(sudo)
fi

bash build.sh --local "$arch"
exec "${sudo_cmd[@]}" env "DNS_UI_BIN=$PWD/dist/dns-ui-linux-$arch" bash install.sh
