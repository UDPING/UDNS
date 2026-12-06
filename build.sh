#!/usr/bin/env bash
# Builds UDNS for Linux. Run ./build.sh to choose the version and architectures, or pass
# --local amd64 or --local arm64 for a source install. It downloads the newest geo files,
# builds the web panel into the binary and writes the binaries and sha256sums.txt to dist/.
set -euo pipefail
export LC_ALL=C
cd "$(dirname "$0")"

ARCHES=(amd64 arm64)
GEO=internal/geo/data
GEO_REL=https://github.com/Loyalsoldier/v2ray-rules-dat/releases
VERSION_PKG=github.com/UDPING/UDNS/internal/version

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
  BOLD=$'\e[1m' BLUE=$'\e[1;34m' RED=$'\e[1;31m' YELLOW=$'\e[1;33m' OFF=$'\e[0m'
else
  BOLD='' BLUE='' RED='' YELLOW='' OFF=''
fi
COLS=$(tput cols 2>/dev/null || echo 80)
[[ $COLS =~ ^[0-9]+$ ]] || COLS=80

msg() { printf '%s::%s %s%s%s\n' "$BLUE" "$OFF" "$BOLD" "$*" "$OFF"; }
warn() { printf '%swarning:%s %s\n' "$YELLOW" "$OFF" "$*" >&2; }
error() { printf '%serror:%s %s\n' "$RED" "$OFF" "$*" >&2; }
die() { error "$*"; exit 1; }

# ask PROMPT: reads one answer into REPLY (empty at the end of input, which means the default)
ask() {
  printf '%s' "$1"
  read -r REPLY || true
  [ -t 0 ] || printf '%s\n' "$REPLY"
}

human() {
  awk -v b="$1" 'BEGIN { split("B KiB MiB GiB", u, " "); i = 1
    while (b >= 1024 && i < 4) { b /= 1024; i++ }
    printf (i == 1 ? "%d %s" : "%.1f %s"), b, u[i] }'
}

fsize() { if [ -f "$1" ]; then stat -c %s "$1" 2>/dev/null || stat -f %z "$1"; else echo 0; fi; }

now() { printf '%s' "${EPOCHREALTIME:-$(date +%s.%N)}"; } # EPOCHREALTIME needs bash 5

TMP=$(mktemp -d)
CURL_PID=''
cleanup() {
  if [ -n "$CURL_PID" ]; then kill "$CURL_PID" 2>/dev/null || true; fi
  rm -rf "$TMP"
}
trap cleanup EXIT
trap 'echo; error "interrupted"; exit 130' INT TERM

# --- questions -----------------------------------------------------------------------------

ask_version() {
  local last def
  last=$(git describe --tags --abbrev=0 2>/dev/null || true)
  if def=$(git describe --tags --exact-match 2>/dev/null); then
    :
  elif [[ $last =~ ^v?([0-9]+)\.([0-9]+)\.([0-9]+)(-.+)?$ ]]; then
    # after v1.2.3 offer v1.2.4, after v1.2.3-beta1 offer v1.2.3
    if [ -n "${BASH_REMATCH[4]}" ]; then
      def=v${BASH_REMATCH[1]}.${BASH_REMATCH[2]}.${BASH_REMATCH[3]}
    else
      def=v${BASH_REMATCH[1]}.${BASH_REMATCH[2]}.$((10#${BASH_REMATCH[3]} + 1))
    fi
  else
    def=v0.1.0
  fi
  msg "Version to build (last tag: ${last:-none})"
  while :; do
    ask "Enter a version (default=$def): "
    VERSION=${REPLY:-$def}
    [[ $VERSION == v* ]] || VERSION=v$VERSION
    [[ $VERSION =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] && return
    error "invalid version: $REPLY (write it like 1.2.3, v1.2.3 or v1.2.3-beta1)"
  done
}

# choose VAR HEADING ITEM...: a numbered list with "all" as 1), answered the pacman way
# ("2 3", "2-3", "^2" to leave one out, 1 or "all" or nothing for all). The chosen items go
# into the array VAR.
choose() {
  local -n picked=$1
  local heading=$2
  shift 2
  local items=("$@") n=$# i j k lo hi neg tok bad line='  1) all'
  local -a toks on
  msg "$heading"
  for i in "${!items[@]}"; do line+="  $((i + 2))) ${items[i]}"; done
  printf ' %s\n\n' "$line"
  while :; do
    ask "Enter a selection (default=all): "
    read -ra toks <<<"${REPLY//,/ }"
    on=() bad=''
    # an answer made only of "^n" parts starts from everything
    neg=1
    for tok in "${toks[@]}"; do [[ $tok == ^* ]] || neg=0; done
    if [ "$neg" = 1 ]; then for ((j = 1; j <= n; j++)); do on[j]=1; done; fi
    for tok in "${toks[@]}"; do
      neg=0
      i=${tok#^}
      [ "$i" = "$tok" ] || neg=1
      [ "${i,,}" != all ] || i=1
      if [[ $i =~ ^([0-9]+)-([0-9]+)$ ]]; then
        lo=$((10#${BASH_REMATCH[1]})) hi=$((10#${BASH_REMATCH[2]}))
      elif [[ $i =~ ^[0-9]+$ ]]; then
        lo=$((10#$i)) hi=$((10#$i))
      else
        bad=$tok; break
      fi
      if ((lo < 1 || hi > n + 1 || lo > hi)); then bad=$tok; break; fi
      # list number k is item k-1; number 1 ("all") is every item
      for ((k = lo; k <= hi; k++)); do
        for ((j = 1; j <= n; j++)); do
          if ((k == 1 || k - 1 == j)); then
            if ((neg)); then unset 'on[j]'; else on[j]=1; fi
          fi
        done
      done
    done
    if [ -n "$bad" ]; then error "invalid value: $bad"; continue; fi
    picked=()
    for ((j = 1; j <= n; j++)); do
      if [ -n "${on[j]:-}" ]; then picked+=("${items[j - 1]}"); fi
    done
    [ ${#picked[@]} -gt 0 ] && return
    error "nothing selected"
  done
}

confirm() {
  local a names=() joined
  for a in "${TARGETS[@]}"; do names+=("udns-linux-$a"); done
  printf -v joined '%s  ' "${names[@]}"
  echo
  printf '%sTargets (%d)%s %s\n\n' "$BOLD" ${#names[@]} "$OFF" "${joined%  }"
  printf '%s%-11s%s %s\n' "$BOLD" "Version:" "$OFF" "$VERSION"
  printf '%s%-11s%s %s\n' "$BOLD" "Commit:" "$OFF" "$COMMIT"
  printf '%s%-11s%s %s\n' "$BOLD" "Geo files:" "$OFF" "newest Loyalsoldier/v2ray-rules-dat release"
  printf '%s%-11s%s %s\n' "$BOLD" "Output:" "$OFF" "dist/ (old builds there are removed)"
  if [ -n "$DIRTY" ]; then
    echo
    warn "there are uncommitted changes, so the build is not exactly commit ${COMMIT%-dirty}"
  fi
  echo
  ask "$BLUE::$OFF ${BOLD}Proceed with build? [Y/n]$OFF "
  case $REPLY in
    '' | [Yy] | [Yy][Ee][Ss]) ;;
    *) exit 0 ;;
  esac
}

# --- geo files -----------------------------------------------------------------------------

# progress NAME DONE TOTAL START [end]: one pacman style download line
progress() {
  awk -v name="$1" -v got="$2" -v total="$3" -v t0="$4" -v t1="$(now)" -v end="${5:-}" \
    -v cols="$COLS" '
    function human(b, i) { i = 1; while (b >= 1024 && i < 4) { b /= 1024; i++ }
      return sprintf("%.1f %s", b, u[i]) }
    BEGIN {
      split("B KiB MiB GiB", u, " ")
      el = t1 - t0; rate = el > 0.1 ? got / el : 0
      if (end) { pct = 100; secs = el }
      else {
        pct = total > 0 ? int(got * 100 / total) : 0
        secs = (rate > 0 && total > got) ? (total - got) / rate : 0
      }
      if (pct > 100) pct = 100
      if (cols < 60) {
        w = cols - 7; if (w < 4) w = 4
        printf " %-" w "s %3d%%", substr(name, 1, w), pct
        exit
      }
      namew = int(cols * 6 / 10) - 31; if (namew < 8) namew = 8
      info = sprintf(" %-" namew "s %10s %12s %02d:%02d", substr(name, 1, namew), human(got),
        human(rate) "/s", int(secs / 60), int(secs) % 60)
      barw = cols - 1 - length(info) - 8; if (barw < 5) barw = 5
      fill = int(barw * pct / 100); bar = ""
      for (i = 0; i < barw; i++) bar = bar (i < fill ? "#" : "-")
      printf "%s [%s] %3d%%", info, bar, pct
    }'
}

# download URL FILE NAME: downloads with a progress line
download() {
  local url=$1 out=$2 name=$3 total start
  total=$(curl -fsSLI "$url" 2>/dev/null | tr -d '\r' |
    awk 'tolower($1) == "content-length:" { n = $2 } END { print n + 0 }') || total=0
  start=$(now)
  curl -fsSL -o "$out" "$url" &
  CURL_PID=$!
  if [ -t 1 ]; then
    while kill -0 "$CURL_PID" 2>/dev/null; do
      printf '\r'
      progress "$name" "$(fsize "$out")" "$total" "$start"
      sleep 0.2
    done
  fi
  if ! wait "$CURL_PID"; then
    CURL_PID=''
    if [ -t 1 ]; then echo; fi
    return 1
  fi
  CURL_PID=''
  if [ -t 1 ]; then printf '\r'; fi
  progress "$name" "$(fsize "$out")" "$total" "$start" end
  echo
}

sync_geo() {
  local tag f want
  rm -f "$GEO"/*.tmp
  tag=$(curl -fsSI "$GEO_REL/latest" | tr -d '\r' | sed -n 's#^[Ll]ocation: .*/tag/##p') || true
  [ -n "$tag" ] || die "cannot reach $GEO_REL"
  msg "Synchronizing geo files (release $tag)..."
  for f in geosite.dat geoip.dat; do
    want=$(curl -fsSL "$GEO_REL/download/$tag/$f.sha256sum" | cut -d' ' -f1) ||
      die "$f: cannot download its checksum"
    [ ${#want} = 64 ] || die "$f: the checksum file is not valid"
    if [ -f "$GEO/$f" ] && [ "$(sha256sum "$GEO/$f" | cut -d' ' -f1)" = "$want" ]; then
      printf ' %s is up to date\n' "$f"
      continue
    fi
    download "$GEO_REL/download/$tag/$f" "$TMP/$f" "$f" || die "failed to download $f"
    [ "$(sha256sum "$TMP/$f" | cut -d' ' -f1)" = "$want" ] ||
      die "$f: checksum mismatch, the download is broken"
  done
  # both files are checked before either one replaces the old copy
  for f in geosite.dat geoip.dat; do
    if [ -f "$TMP/$f" ]; then mv "$TMP/$f" "$GEO/$f"; fi
  done
  echo "$tag" >"$GEO/version.txt"
}

# --- build ---------------------------------------------------------------------------------

# quiet WHAT COMMAND...: runs a command and shows its output only when it fails
quiet() {
  local what=$1
  shift
  if ! "$@" >"$TMP/log" 2>&1; then
    error "$what failed:"
    cat "$TMP/log" >&2
    exit 1
  fi
}

build_web() (
  msg "Building the web panel..."
  cd web
  if [ node_modules/.package-lock.json -nt package-lock.json ]; then
    echo "(1/3) npm packages are up to date"
  else
    echo "(1/3) Installing npm packages..."
    quiet "npm ci" npm ci --no-audit --no-fund
  fi
  echo "(2/3) Checking types..."
  quiet "the type check" node_modules/.bin/tsc --noEmit -p .
  echo "(3/3) Bundling pages..."
  quiet "the web build" node build.mjs
)

build_binaries() {
  local i=0 n=${#TARGETS[@]} arch out left right w t0 secs built ldflags
  built=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  ldflags="-s -w -X $VERSION_PKG.Version=$VERSION -X $VERSION_PKG.Commit=$COMMIT -X $VERSION_PKG.Built=$built"
  mkdir -p dist
  rm -f dist/udns-linux-* dist/sha256sums.txt
  msg "Building binaries..."
  for arch in "${TARGETS[@]}"; do
    i=$((i + 1))
    out=dist/udns-linux-$arch
    left="($i/$n) Building udns-linux-$arch..."
    printf '%s' "$left"
    t0=$SECONDS
    if ! CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -ldflags "$ldflags" \
      -o "$out" ./cmd/udns >"$TMP/log" 2>&1; then
      echo
      error "the $arch build failed:"
      cat "$TMP/log" >&2
      exit 1
    fi
    secs=$((SECONDS - t0))
    right="$(human "$(fsize "$out")")  $(printf '%02d:%02d' $((secs / 60)) $((secs % 60)))"
    w=$((COLS - 1 - ${#left}))
    [ "$w" -gt ${#right} ] || w=$((${#right} + 1))
    printf "%${w}s\n" "$right"
  done
  msg "Writing checksums..."
  (cd dist && sha256sum udns-linux-* >sha256sums.txt)
}

# --- main ----------------------------------------------------------------------------------

missing=()
for t in go node npm curl sha256sum; do command -v "$t" >/dev/null 2>&1 || missing+=("$t"); done
[ ${#missing[@]} = 0 ] || die "missing tools: ${missing[*]}"

COMMIT=$(git rev-parse --short HEAD 2>/dev/null || echo unknown)
DIRTY=''
if [ "$COMMIT" != unknown ] && [ -n "$(git status --porcelain --untracked-files=no 2>/dev/null)" ]; then
  DIRTY=1
  COMMIT=$COMMIT-dirty
fi

VERSION=''
TARGETS=()
case ${1:-} in
  --release)
    [[ $# == 2 && $2 =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die 'usage: ./build.sh --release vMAJOR.MINOR.PATCH'
    [ "$COMMIT" != unknown ] && [ -z "$DIRTY" ] || die 'release builds require a clean Git checkout'
    VERSION=$2
    TARGETS=("${ARCHES[@]}")
    ;;
  --local)
    [[ $# == 2 && ( $2 == amd64 || $2 == arm64 ) ]] || die 'usage: ./build.sh --local amd64|arm64'
    VERSION=v0.1.0-dev
    TARGETS=("$2")
    ;;
  '')
    ask_version
    echo
    choose TARGETS "There are ${#ARCHES[@]} architectures available:" "${ARCHES[@]}"
    confirm
    ;;
  *) die 'usage: ./build.sh [--local amd64|arm64 | --release vMAJOR.MINOR.PATCH]' ;;
esac
sync_geo
build_web
build_binaries
msg "Built UDNS $VERSION ($COMMIT) in dist/"
