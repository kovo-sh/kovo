#!/bin/sh
# Kovo installer for macOS (arm64/x64) and Linux (x64/arm64). No sudo; uses your Node when it is new enough.
#
#   curl -fsSL https://kovo.sh/install.sh | sh
#   curl -fsSL https://kovo.sh/install.sh | sh -s -- --no-setup
#   (no curl? `wget -qO- https://kovo.sh/install.sh | sh` does the same)
#
# What it does, all inside ~/.kovo:
#   1. reuses the `node` on PATH when it is >= NODE_MIN_VERSION (and has a working npm); otherwise
#      downloads the pinned Node LTS from nodejs.org, checks its SHA-256 against the hash pinned below AND the
#      official SHASUMS256.txt, and installs it to ~/.kovo/runtime/node;
#   2. installs the Kovo CLI to ~/.kovo/cli. Default: `@kovo-sh/cli` from https://registry.npmjs.org at the exact
#      version of its `latest` dist-tag, with npm (--ignore-scripts, npm's sha512 integrity check, then
#      `npm audit signatures`). With KOVO_INSTALL_REF=<tag or branch> (testers): packages/cli from a GitHub source
#      tarball instead, at the commit whose server images (ghcr.io sha-<commit>) are published, so CLI and server come
#      from one commit (main and tags: the newest published first-parent commit; any other branch: its tip, with
#      the nearest published ancestor's server when the tip has none). Each case has one path: a failed install
#      stops, it never falls back to the other;
#   3. writes the ~/.kovo/bin/kovo shim and adds ~/.kovo/bin to PATH (one marked block) in your login profile
#      (~/.profile, plus ~/.bash_profile / ~/.zprofile where used) and at the TOP of ~/.bashrc, before its
#      interactive-only guard, so non-interactive agent shells and `bash -lc` find `kovo` too;
#   4. runs `kovo setup` (skip with --no-setup). Any other arguments are passed through to `kovo setup`.
set -eu

# The CLI's own minimum (packages/cli/package.json `engines.node`; tests/cli-installer.test.ts pins them equal).
NODE_MIN_VERSION='20.11.0'
NODE_VERSION='24.24.0'
# Pinned SHA-256 per platform for node-v24.24.0 (from https://nodejs.org/dist/v24.24.0/SHASUMS256.txt), and the size of each
# download in MB (its Content-Length), to tell the user.
NODE_SHA256_DARWIN_ARM64='a729e07b7a04780eaf657544ab0a6d6c25a64a06f835cbc4caf50d9fe4126e14'
NODE_MB_DARWIN_ARM64='53'
NODE_SHA256_DARWIN_X64='584e8ea7a28ae61bd74d550c23883026b6febf7c0def35588a0ff62128875272'
NODE_MB_DARWIN_X64='55'
NODE_SHA256_LINUX_ARM64='b6f6681e3560e4d61ffbcd6686e25640624276f4b6b28015647bbeee0fb9a5a8'
NODE_MB_LINUX_ARM64='58'
NODE_SHA256_LINUX_X64='dde10a3a9dc4b3a942ecd0aef322dd9ed3ad869eebe7988cfba8101efd6ea937'
NODE_MB_LINUX_X64='59'
NODE_SHA256_LINUX_X64_MUSL='d1925d6e631a2182b4982b0fd694e4e8a5aedee3dae26c82d5f47b13acc616b6'
NODE_MB_LINUX_X64_MUSL='61'

GITHUB_REPO='kovo-sh/kovo'
NODE_BASE_URL='https://nodejs.org/dist'
CLI_BASE_URL='https://codeload.github.com'
# GitHub builds the source download on request and does not say how large it is.
CLI_SOURCE_MB='40'
GITHUB_API_URL='https://api.github.com'
GHCR_URL='https://ghcr.io'
# How many first-parent commits of KOVO_INSTALL_REF to check for published server images before giving up.
IMAGE_WALK_MAX_COMMITS='50'
NPM_REGISTRY='https://registry.npmjs.org'
CLI_PACKAGE='@kovo-sh/cli'
CLI_PACKAGE_ESCAPED='@kovo-sh%2fcli'
# `npm audit signatures` verifies registry signatures and provenance attestations from npm 9.5.0 on.
NPM_AUDIT_MIN_VERSION='9.5.0'
CURL_PROTO='=https'

# Test-only overrides (tests/cli-installer.test.ts). They are honored ONLY when every overridden URL is a loopback
# http://127.0.0.1 fixture server, so a real install can never be redirected or have its pinned hash replaced.
if [ -n "${KOVO_INSTALL_TEST_NODE_BASE_URL:-}${KOVO_INSTALL_TEST_CLI_BASE_URL:-}${KOVO_INSTALL_TEST_NPM_REGISTRY_URL:-}${KOVO_INSTALL_TEST_NODE_SHA256:-}${KOVO_INSTALL_TEST_GITHUB_API_URL:-}${KOVO_INSTALL_TEST_GHCR_URL:-}" ]; then
  for url in "${KOVO_INSTALL_TEST_NODE_BASE_URL:-}" "${KOVO_INSTALL_TEST_CLI_BASE_URL:-}" "${KOVO_INSTALL_TEST_NPM_REGISTRY_URL:-}" \
    "${KOVO_INSTALL_TEST_GITHUB_API_URL:-}" "${KOVO_INSTALL_TEST_GHCR_URL:-}"; do
    case "$url" in
      '' | http://127.0.0.1:*) ;;
      *) printf 'kovo-install: error: KOVO_INSTALL_TEST_* URLs must be http://127.0.0.1 fixtures\n' >&2; exit 1 ;;
    esac
  done
  if [ -z "${KOVO_INSTALL_TEST_NODE_BASE_URL:-}" ] && [ -n "${KOVO_INSTALL_TEST_NODE_SHA256:-}" ]; then
    printf 'kovo-install: error: KOVO_INSTALL_TEST_NODE_SHA256 requires KOVO_INSTALL_TEST_NODE_BASE_URL\n' >&2
    exit 1
  fi
  NODE_BASE_URL="${KOVO_INSTALL_TEST_NODE_BASE_URL:-$NODE_BASE_URL}"
  CLI_BASE_URL="${KOVO_INSTALL_TEST_CLI_BASE_URL:-$CLI_BASE_URL}"
  NPM_REGISTRY="${KOVO_INSTALL_TEST_NPM_REGISTRY_URL:-$NPM_REGISTRY}"
  GITHUB_API_URL="${KOVO_INSTALL_TEST_GITHUB_API_URL:-$GITHUB_API_URL}"
  GHCR_URL="${KOVO_INSTALL_TEST_GHCR_URL:-$GHCR_URL}"
  CURL_PROTO='=https,http'
fi

say() { printf 'kovo-install: %s\n' "$*" >&2; }
die() { printf 'kovo-install: error: %s\n' "$*" >&2; exit 1; }

check_ref() {
  case "$1" in
    *[!A-Za-z0-9._/-]* | -* | */ | /* | *..*) die "KOVO_INSTALL_REF '$1' is not a valid git ref name." ;;
  esac
}
# Validate an explicit ref before downloading anything.
if [ -n "${KOVO_INSTALL_REF:-}" ]; then check_ref "$KOVO_INSTALL_REF"; fi

RUN_SETUP=1
for arg in "$@"; do
  [ "$arg" = '--no-setup' ] && RUN_SETUP=0
done

[ -n "${HOME:-}" ] || die 'HOME is not set.'
[ "$(id -u)" != '0' ] || die 'run the installer as your normal user, not root (Kovo needs no sudo).'

KOVO_DIR="$HOME/.kovo"
BIN_DIR="$KOVO_DIR/bin"
RUNTIME_DIR="$KOVO_DIR/runtime"
NODE_DIR="$RUNTIME_DIR/node"
CLI_DIR="$KOVO_DIR/cli"

# ---------------------------------------------------------------------------------------------------------------
# Tools
# ---------------------------------------------------------------------------------------------------------------
need() { command -v "$1" >/dev/null 2>&1 || die "'$1' is required but not installed."; }
need uname
OS_RELEASE_FILE='/etc/os-release'

# >>> extract_tgz (tests/install-sh-extract.test.mjs runs this block on its own)
# Unpack every .tar.gz with `tar` when present; a minimal Linux without tar (e.g. Fedora minimal) falls back to
# python3's tarfile. The fallback refuses absolute paths, `..`, links leaving the target, entries under a symlink
# and devices/FIFOs BEFORE extracting anything, then extracts with the `data` filter when this Python has it
# (3.12+, and 3.8.17/3.9.17/3.10.12/3.11.4 backports).
tar_install_hint() { # the package command for this distro (informational; read from /etc/os-release, never sourced)
  _distro="$(sed -n 's/^ID=//p; s/^ID_LIKE=//p' "$OS_RELEASE_FILE" 2>/dev/null | tr -d '"' | tr '\n' ' ')"
  for _id in $_distro; do
    case "$_id" in
      fedora | rhel | centos | rocky | almalinux | amzn | ol) printf 'sudo dnf install -y tar'; return ;;
      debian | ubuntu | linuxmint | pop) printf 'sudo apt-get install -y tar'; return ;;
      opensuse* | suse | sles | sled) printf 'sudo zypper install -y tar'; return ;;
      alpine) printf 'sudo apk add tar'; return ;;
      arch | manjaro | endeavouros) printf 'sudo pacman -S --needed tar'; return ;;
    esac
  done
  printf "install the 'tar' package with your system's package manager"
}

extract_tgz() { # <archive> <dir> [strip components]
  _strip="${3:-0}"
  if command -v tar >/dev/null 2>&1; then
    if [ "$_strip" -gt 0 ]; then
      tar -xzf "$1" -C "$2" --strip-components="$_strip"
    else
      tar -xzf "$1" -C "$2"
    fi
    return
  fi
  if command -v python3 >/dev/null 2>&1; then
    say "'tar' is not installed; unpacking $(basename "$1") with python3"
    python3 -I - "$1" "$2" "$_strip" <<'PY_EXTRACT'
import os, sys, tarfile

archive, dest, strip = sys.argv[1], sys.argv[2], int(sys.argv[3])
root = os.path.realpath(dest)


def refuse(name, why):
    sys.stderr.write("kovo-install: error: refusing %s: member %r %s.\n" % (os.path.basename(archive), name, why))
    sys.exit(1)


def parts_of(path):
    return [p for p in path.split("/") if p not in ("", ".")]


def inside(path):
    return path == root or path.startswith(root + os.sep)


with tarfile.open(archive, "r:gz") as tf:
    members = []
    symlinks = set()
    for m in tf.getmembers():
        parts = parts_of(m.name)
        if m.name.startswith("/"):
            refuse(m.name, "has an absolute path")
        if ".." in parts:
            refuse(m.name, "contains '..'")
        if not (m.isfile() or m.isdir() or m.issym() or m.islnk()):
            refuse(m.name, "is a device, FIFO or other special file")
        if len(parts) <= strip:
            continue
        m.name = "/".join(parts[strip:])
        if m.islnk():
            link = parts_of(m.linkname)
            if m.linkname.startswith("/") or ".." in link or len(link) <= strip:
                refuse(m.name, "is a hard link outside the target")
            m.linkname = "/".join(link[strip:])
        if m.issym():
            target = os.path.normpath(os.path.join(root, os.path.dirname(m.name), m.linkname))
            if m.linkname.startswith("/") or not inside(target):
                refuse(m.name, "is a symlink pointing outside the target")
            symlinks.add(m.name)
        members.append(m)
    for m in members:
        for path in [m.name, m.linkname] if m.islnk() else [m.name]:
            p = path.split("/")
            if any("/".join(p[:i]) in symlinks for i in range(1, len(p))):
                refuse(m.name, "sits under a symlink")
    if hasattr(tarfile, "data_filter"):
        tf.extractall(dest, members=members, filter="data")
    else:
        tf.extractall(dest, members=members)
PY_EXTRACT
    return
  fi
  die "cannot unpack $(basename "$1"): neither 'tar' nor 'python3' is installed, and Kovo needs one of them to unpack \
its downloads. Install tar ($(tar_install_hint)), then rerun the installer."
}
# <<< extract_tgz
need mkdir
need rm
need mv

if command -v curl >/dev/null 2>&1; then
  fetch() { curl --proto "$CURL_PROTO" --proto-redir '=https' -fsSL --retry 2 -o "$2" "$1"; }
  fetch_stdout() { curl --proto "$CURL_PROTO" --proto-redir '=https' -fsSL --retry 2 "$1"; }
elif command -v wget >/dev/null 2>&1; then
  fetch() { wget -q -O "$2" "$1"; }
  fetch_stdout() { wget -q -O - "$1"; }
else
  die "either 'curl' or 'wget' is required."
fi

if command -v sha256sum >/dev/null 2>&1; then
  sha256_of() { sha256sum "$1" | cut -d ' ' -f 1; }
elif command -v shasum >/dev/null 2>&1; then
  sha256_of() { shasum -a 256 "$1" | cut -d ' ' -f 1; }
else
  die "either 'sha256sum' or 'shasum' is required to verify downloads."
fi

# ---------------------------------------------------------------------------------------------------------------
# Platform
# ---------------------------------------------------------------------------------------------------------------
case "$(uname -s)" in
  Darwin) NODE_OS='darwin' ;;
  Linux) NODE_OS='linux' ;;
  *) die "unsupported OS '$(uname -s)'. On Windows use install.ps1 (irm https://kovo.sh/install.ps1 | iex)." ;;
esac
MACHINE="$(uname -m)"
case "$MACHINE" in
  x86_64 | amd64) NODE_ARCH='x64' ;;
  arm64 | aarch64) NODE_ARCH='arm64' ;;
  *) die "unsupported CPU architecture '$MACHINE' (need x64 or arm64)." ;;
esac
# Rosetta: an x64 shell on Apple silicon still gets the native arm64 runtime.
if [ "$NODE_OS" = 'darwin' ] && [ "$NODE_ARCH" = 'x64' ] && [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || echo 0)" = '1' ]; then
  NODE_ARCH='arm64'
fi

# Linux systems whose own programs run on musl need the musl build. Ask the system's loader tool, and the loader that
# `cat` itself runs on: a glibc system with musl installed beside it still counts as glibc, and the other way round.
NODE_LIBC=''
if [ "$NODE_OS" = 'linux' ] && { ldd --version 2>&1; cat /proc/self/maps 2>/dev/null; } | grep -Eq 'musl libc|/ld-musl-'; then
  NODE_LIBC='-musl'
fi
NODE_PLATFORM="${NODE_OS}-${NODE_ARCH}${NODE_LIBC}"

case "$NODE_PLATFORM" in
  darwin-arm64) NODE_SHA256="$NODE_SHA256_DARWIN_ARM64" NODE_MB="$NODE_MB_DARWIN_ARM64" ;;
  darwin-x64) NODE_SHA256="$NODE_SHA256_DARWIN_X64" NODE_MB="$NODE_MB_DARWIN_X64" ;;
  linux-arm64) NODE_SHA256="$NODE_SHA256_LINUX_ARM64" NODE_MB="$NODE_MB_LINUX_ARM64" ;;
  linux-x64) NODE_SHA256="$NODE_SHA256_LINUX_X64" NODE_MB="$NODE_MB_LINUX_X64" ;;
  linux-x64-musl) NODE_SHA256="$NODE_SHA256_LINUX_X64_MUSL" NODE_MB="$NODE_MB_LINUX_X64_MUSL" ;;
  *) NODE_SHA256='' NODE_MB='' ;; # nodejs.org publishes no build; only an installed Node.js works here
esac
if [ -n "$NODE_SHA256" ] && [ -n "${KOVO_INSTALL_TEST_NODE_SHA256:-}" ]; then NODE_SHA256="$KOVO_INSTALL_TEST_NODE_SHA256"; fi

NODE_DIST="node-v${NODE_VERSION}-${NODE_PLATFORM}"
NODE_TARBALL="${NODE_DIST}.tar.gz"

# ---------------------------------------------------------------------------------------------------------------
# Staging (inside ~/.kovo so the final moves stay on one filesystem; removed on any exit)
# ---------------------------------------------------------------------------------------------------------------
KOVO_DIR_EXISTED=0
[ ! -d "$KOVO_DIR" ] || KOVO_DIR_EXISTED=1
mkdir -p "$KOVO_DIR"
chmod 700 "$KOVO_DIR"
STAGE="$KOVO_DIR/.install-tmp.$$"
rm -rf "$STAGE"
mkdir -p "$STAGE"
cleanup() {
  rm -rf "$STAGE"
  # A failed first install also removes the ~/.kovo it created (rmdir: only while it is empty).
  [ "$KOVO_DIR_EXISTED" = '1' ] || rmdir "$KOVO_DIR" 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# ---------------------------------------------------------------------------------------------------------------
# 1. Node runtime: the system `node` when it is new enough, else the pinned download
# ---------------------------------------------------------------------------------------------------------------
version_at_least() { # <version> <minimum>: dotted numeric compare; anything unparsable is "too old"
  printf '%s %s\n' "$1" "$2" | awk '{
    if ($1 !~ /^[0-9]+\.[0-9]+\.[0-9]+/) exit 1
    split($1, v, "."); split($2, m, ".")
    for (i = 1; i <= 3; i++) { if (v[i] + 0 > m[i] + 0) exit 0; if (v[i] + 0 < m[i] + 0) exit 1 }
    exit 0
  }'
}

# An npm that runs with <node dir>'s Node first on PATH: the one beside that Node, else the one on PATH (many systems
# package npm separately, or keep it in another folder than the Node binary).
npm_version() { PATH="$1:$PATH" "$2" --version 2>/dev/null; } # <node dir> <npm>
find_npm() { # <node dir>: prints the npm's path; fails when none works
  for _npm in "$1/npm" "$(command -v npm 2>/dev/null || true)"; do
    if [ -x "$_npm" ] && npm_version "$1" "$_npm" >/dev/null; then printf '%s\n' "$_npm"; return 0; fi
  done
  return 1
}

die_node_cannot_run() { # <the system's own error>
  # A loader can print one line per missing symbol (thousands); the cause is in the first ones.
  printf '%s\n' "$1" | awk 'NR <= 5 { print } END { if (NR > 5) print "(" NR - 5 " more lines)" }' >&2
  die "This computer cannot run the Node.js that Kovo downloads. Install Node.js ${NODE_MIN_VERSION} or newer and npm \
with your system's package manager, then run this again."
}

SYSTEM_NODE=''
SYSTEM_NODE_VERSION=''
NPM_BIN=''
if command -v node >/dev/null 2>&1; then
  found_version="$(node -p process.versions.node 2>/dev/null || true)"
  if version_at_least "$found_version" "$NODE_MIN_VERSION"; then
    # The real binary, not a version-manager shim that could pick another Node later.
    SYSTEM_NODE="$(node -p process.execPath 2>/dev/null || true)"
    case "$SYSTEM_NODE" in
      /*) [ -x "$SYSTEM_NODE" ] && SYSTEM_NODE_VERSION="$found_version" || SYSTEM_NODE='' ;;
      *) SYSTEM_NODE='' ;;
    esac
    # The npm path needs a working npm; without one, use the pinned runtime (it has npm).
    if [ -n "$SYSTEM_NODE" ] && [ -z "${KOVO_INSTALL_REF:-}" ] && ! NPM_BIN="$(find_npm "$(dirname "$SYSTEM_NODE")")"; then
      say "your Node.js v${SYSTEM_NODE_VERSION} at ${SYSTEM_NODE} has no working npm; using Kovo's own Node.js"
      SYSTEM_NODE=''
      SYSTEM_NODE_VERSION=''
    fi
    # `kovo` sends its requests through a proxy with this function of Node.js (packages/cli/src/outside-request.mjs).
    if [ -n "$SYSTEM_NODE" ] && [ -n "$NODE_SHA256" ] \
      && [ -n "${https_proxy:-}${HTTPS_PROXY:-}${http_proxy:-}${HTTP_PROXY:-}" ] \
      && ! "$SYSTEM_NODE" -e 'process.exit(require("http").setGlobalProxyFromEnv ? 0 : 1)' >/dev/null 2>&1; then
      say "your Node.js v${SYSTEM_NODE_VERSION} at ${SYSTEM_NODE} is too old to use your proxy; using Kovo's own Node.js"
      SYSTEM_NODE=''
      SYSTEM_NODE_VERSION=''
    fi
  else
    say "the node on PATH is ${found_version:-unknown}; Kovo needs ${NODE_MIN_VERSION} or newer"
  fi
fi

if [ -n "$SYSTEM_NODE" ]; then
  say "using your Node.js v${SYSTEM_NODE_VERSION} at ${SYSTEM_NODE} (no download needed)"
else
[ -n "$NODE_SHA256" ] || die_node_cannot_run "kovo-install: nodejs.org has no Node.js v${NODE_VERSION} build for ${NODE_PLATFORM}"
say "downloading Node.js v${NODE_VERSION} (${NODE_PLATFORM}, ${NODE_MB} MB; this can take several minutes on a slow connection)"
fetch "${NODE_BASE_URL}/v${NODE_VERSION}/${NODE_TARBALL}" "$STAGE/$NODE_TARBALL" \
  || die "could not download ${NODE_BASE_URL}/v${NODE_VERSION}/${NODE_TARBALL}"
fetch "${NODE_BASE_URL}/v${NODE_VERSION}/SHASUMS256.txt" "$STAGE/SHASUMS256.txt" \
  || die "could not download ${NODE_BASE_URL}/v${NODE_VERSION}/SHASUMS256.txt"

PUBLISHED_SHA256="$(awk -v f="$NODE_TARBALL" '$2 == f { print $1 }' "$STAGE/SHASUMS256.txt")"
[ -n "$PUBLISHED_SHA256" ] || die "SHASUMS256.txt has no entry for ${NODE_TARBALL}."
[ "$PUBLISHED_SHA256" = "$NODE_SHA256" ] \
  || die "SHASUMS256.txt hash for ${NODE_TARBALL} does not match the hash pinned in this installer. Aborting."
ACTUAL_SHA256="$(sha256_of "$STAGE/$NODE_TARBALL")"
[ "$ACTUAL_SHA256" = "$NODE_SHA256" ] \
  || die "checksum mismatch for ${NODE_TARBALL} (expected ${NODE_SHA256}, got ${ACTUAL_SHA256}). Aborting."
say "verified SHA-256 ${NODE_SHA256}"

mkdir -p "$STAGE/node-extract"
extract_tgz "$STAGE/$NODE_TARBALL" "$STAGE/node-extract" || die "could not extract ${NODE_TARBALL}."
[ -x "$STAGE/node-extract/$NODE_DIST/bin/node" ] || die "${NODE_TARBALL} has no ${NODE_DIST}/bin/node."
# The inner shell's stderr goes to the file too: it reports a missing loader or a crash when Node itself cannot.
NODE_RUN_STATUS=0
STAGED_NODE_VERSION="$(exec 2>"$STAGE/node-error"; "$STAGE/node-extract/$NODE_DIST/bin/node" --version)" || NODE_RUN_STATUS=$?
if [ "$NODE_RUN_STATUS" != '0' ]; then
  NODE_ERROR="$(cat "$STAGE/node-error")"
  die_node_cannot_run "${NODE_ERROR:-kovo-install: the downloaded Node.js stopped with exit code ${NODE_RUN_STATUS}}"
fi
[ "$STAGED_NODE_VERSION" = "v${NODE_VERSION}" ] \
  || die "downloaded Node reports '${STAGED_NODE_VERSION}', expected v${NODE_VERSION}."
NPM_BIN="$STAGE/node-extract/$NODE_DIST/bin/npm"
fi

# ---------------------------------------------------------------------------------------------------------------
# 2. Kovo CLI: @kovo-sh/cli from npm (default) or packages/cli from a GitHub ref (KOVO_INSTALL_REF)
# ---------------------------------------------------------------------------------------------------------------
if [ -n "$SYSTEM_NODE" ]; then NODE_BIN_DIR="$(dirname "$SYSTEM_NODE")"; else NODE_BIN_DIR="$STAGE/node-extract/$NODE_DIST/bin"; fi
REF="${KOVO_INSTALL_REF:-}"
COMMIT=''
if [ -z "$REF" ]; then
  say "looking up the latest ${CLI_PACKAGE} release on ${NPM_REGISTRY}"
  DIST_TAGS_URL="${NPM_REGISTRY}/-/package/${CLI_PACKAGE_ESCAPED}/dist-tags"
  DIST_TAGS="$(fetch_stdout "$DIST_TAGS_URL")" || die "could not query ${DIST_TAGS_URL}."
  CLI_VERSION="$(printf '%s' "$DIST_TAGS" | tr -d '\n' | sed -n 's/.*"latest"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')"
  # release.yml only ever tags a plain X.Y.Z release `latest` (prereleases go to `next`).
  printf '%s\n' "$CLI_VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' \
    || die "${DIST_TAGS_URL} has no plain X.Y.Z \`latest\` version (got '${CLI_VERSION}')."
  INSTALL_LABEL="${CLI_PACKAGE}@${CLI_VERSION}"
  REINSTALL_REF="v${CLI_VERSION}"

  # Run with the chosen Node first on PATH (npm's `#!/usr/bin/env node`).
  npm_run() { PATH="$NODE_BIN_DIR:$PATH" "$NPM_BIN" "$@"; }
  NPM_VERSION="$(npm_version "$NODE_BIN_DIR" "$NPM_BIN")" || die "could not run npm (${NPM_BIN} --version)."
  # A private project dir and cache inside the staging dir: nothing is written outside ~/.kovo. The user's own npm
  # config (proxy, min-release-age, before, …) still applies; only registry, scripts and the install target are set.
  NPM_PROJECT="$STAGE/npm"
  mkdir -p "$NPM_PROJECT"
  printf '{"name":"kovo-cli-install","private":true}\n' > "$NPM_PROJECT/package.json"
  npm_kovo() {
    npm_run "$@" --prefix "$NPM_PROJECT" --cache "$STAGE/npm-cache" --registry "$NPM_REGISTRY" \
      "--@kovo-sh:registry=$NPM_REGISTRY"
  }
  say "installing ${INSTALL_LABEL} with npm ${NPM_VERSION}"
  if ! npm_kovo install "${CLI_PACKAGE}@${CLI_VERSION}" --ignore-scripts --save-exact --global=false \
    --no-audit --no-fund --no-update-notifier >&2; then
    for setting in before min-release-age; do
      value="$(npm_kovo config get "$setting" 2>/dev/null || true)"
      case "$value" in
        '' | null | undefined | 0) ;;
        *) say "your npm config sets ${setting}=${value}; it can hide a release this new. Kovo does not override it." ;;
      esac
    done
    die "npm could not install ${INSTALL_LABEL} from ${NPM_REGISTRY} (npm output above). Nothing was changed."
  fi
  if version_at_least "$NPM_VERSION" "$NPM_AUDIT_MIN_VERSION"; then
    npm_kovo audit signatures >&2 \
      || die "npm audit signatures could not verify ${INSTALL_LABEL} (npm output above). Nothing was changed."
    say "verified registry signatures for ${INSTALL_LABEL}"
  else
    say "npm ${NPM_VERSION} cannot verify registry signatures (needs ${NPM_AUDIT_MIN_VERSION}+); relying on npm's sha512 check"
  fi
  CLI_SRC="$NPM_PROJECT/node_modules/@kovo-sh/cli"
  [ -f "$CLI_SRC/bin/kovo.mjs" ] && [ -f "$CLI_SRC/src/cli.mjs" ] || die "${INSTALL_LABEL} has no bin/kovo.mjs."
  INSTALLED_VERSION="$(PATH="$NODE_BIN_DIR:$PATH" node -p \
    'JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")).version' "$CLI_SRC/package.json" 2>/dev/null || true)"
  [ "$INSTALLED_VERSION" = "$CLI_VERSION" ] \
    || die "npm installed ${CLI_PACKAGE} '${INSTALLED_VERSION}', expected exactly ${CLI_VERSION}. Aborting."
else
  check_ref "$REF"
  REINSTALL_REF="$REF"
  # The picker (Node's fetch; NODE_USE_ENV_PROXY honors HTTPS_PROXY on Node 24+) is shared verbatim with install.ps1.
  cat > "$STAGE/pick-commit.mjs" <<'PICK_JS'
// Embedded verbatim in install/install.sh and install/install.ps1 (tests/cli-installer.test.ts pins the copies equal).
// Picks the commit whose server images exist, so a git-ref install runs the server built from its own commit.
// main and tags install the CLI from the picked commit (exact pair); any other branch keeps its tip CLI and pins the
// nearest ancestor with images when its tip has none. argv, one of:
//   pick <ref> <owner/repo> <GitHub API base> <ghcr.io base> <walk limit>
//   download <url> <file>   (the source archive of the picked commit, so every GitHub call has the same retry rule)
// `pick` stdout: line 1 = the commit to install the CLI from, line 2 = install.json `server` (JSON), line 3 only when newer
// commits were skipped = install.json `behind` (JSON). Notes go to stderr.
import { createWriteStream } from 'node:fs'
import { Readable } from 'node:stream'
import { pipeline } from 'node:stream/promises'

const [command, ...args] = process.argv.slice(2)
const manifestTypes = [
  'application/vnd.oci.image.index.v1+json',
  'application/vnd.docker.distribution.manifest.list.v2+json',
  'application/vnd.oci.image.manifest.v1+json',
  'application/vnd.docker.distribution.manifest.v2+json',
].join(', ')
const say = msg => process.stderr.write(`kovo-install: ${msg}\n`)
const fail = msg => {
  process.stderr.write(`kovo-install: error: ${msg}\n`)
  process.exit(1)
}
const short = sha => sha.slice(0, 7)
const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`

// Seconds to wait before each new try of a call that got HTTP 500-599 or lost its connection.
const RETRY_PAUSES = [2, 4, 8]
const AGAIN = 'Wait a minute, then run the same line again.'
const toldRetry = new Set()

// `HTTP 404: <GitHub's message>`; the status alone when the body is not JSON (an outage page is HTML).
function statusOf(answer) {
  let message
  try {
    message = JSON.parse(answer.body)?.message
  } catch {
    message = undefined
  }
  return typeof message === 'string' && message !== '' ? `HTTP ${answer.status}: ${message}` : `HTTP ${answer.status}`
}
// When a rate limit ends: `retry-after` (seconds or a date), else the reset time of a used-up quota.
function limitEnd(headers) {
  const after = headers.get('retry-after')
  const reset = headers.get('x-ratelimit-reset')
  let at = NaN
  if (after) at = /^\d+$/.test(after) ? Date.now() + Number(after) * 1000 : Date.parse(after)
  else if (reset && (headers.get('x-ratelimit-remaining') ?? '0') === '0') at = Number(reset) * 1000
  const end = new Date(Math.ceil(at / 60_000) * 60_000)
  if (Number.isNaN(end.getTime())) return AGAIN
  const minutes = Math.max(1, Math.ceil((at - Date.now()) / 60_000))
  const clock = `${String(end.getHours()).padStart(2, '0')}:${String(end.getMinutes()).padStart(2, '0')}`
  return `Run the same line again after ${clock} (in ${plural(minutes, 'minute')}).`
}

// Every call to GitHub and ghcr.io. Resolves { status, body } for an answer the caller must judge; an outage that
// outlasts the retries and a rate limit stop the install here. `what` starts the error message.
async function ask(service, what, url, init = {}, read = res => res.text()) {
  // Only a loopback fixture can shorten the pauses.
  const secondMs = url.startsWith('http://127.0.0.1:') ? Number(process.env.KOVO_INSTALL_TEST_SECOND_MS ?? 1000) : 1000
  const headers = { 'user-agent': 'kovo-install', ...init.headers }
  for (let attempt = 0; ; attempt += 1) {
    let problem
    let advice = AGAIN
    try {
      const res = await fetch(url, { redirect: 'manual', ...init, headers })
      const answer = { status: res.status, body: await read(res) }
      // ghcr.io also answers 403 for an image that is not public.
      if (res.status === 429 || (res.status === 403 && service === 'GitHub')) {
        fail(`${what}: ${service} limits how many requests it takes from this network (${statusOf(answer)}). ${limitEnd(res.headers)}`)
      }
      if (res.status < 500) return answer
      problem = statusOf(answer)
    } catch (error) {
      // fetch wraps every network error; a bare system error is this computer's (a full disk).
      if (error?.syscall) fail(`${what}: ${error.message}`)
      problem = `no answer from ${new URL(url).origin}: ${error?.cause?.message || error?.cause?.code || error?.message || error}`
      advice = `Check your internet connection. ${AGAIN}`
    }
    if (attempt === RETRY_PAUSES.length) fail(`${what} (${problem}). ${advice}`)
    if (!toldRetry.has(service)) say(`${service} has a problem (${problem}); trying again`)
    toldRetry.add(service)
    await new Promise(resolve => setTimeout(resolve, RETRY_PAUSES[attempt] * secondMs))
  }
}
const isOk = answer => answer.status >= 200 && answer.status < 300
function parsed(answer) {
  try {
    return JSON.parse(answer.body)
  } catch {
    return null
  }
}

if (command === 'download') {
  const [url, file] = args
  const what = `could not download ${url}`
  const save = async res => {
    if (!res.ok || res.body === null) return res.text()
    await pipeline(Readable.fromWeb(res.body), createWriteStream(file))
    return ''
  }
  const answer = await ask('GitHub', what, url, { headers: { 'accept-encoding': 'identity' } }, save)
  if (!isOk(answer)) fail(`${what} (${statusOf(answer)}).`)
  process.exit(0)
}

const [ref, repo, apiBase, ghcrBase, walkLimit] = args
const owner = repo.split('/')[0]
const images = [`${owner}/kovo`, `${owner}/kovo-worker`]
const githubJson = { headers: { accept: 'application/vnd.github+json' } }

// One page of `git log <sha>` (newest first), indexed by commit id. A long list takes GitHub seconds, and one of the
// newest commits nearly always has images: ask for few, and for more each time none of them fits (GitHub's maximum is 100).
const commits = new Map()
let pageSize = 10
async function loadHistory(start) {
  const url = `${apiBase}/repos/${repo}/commits?sha=${encodeURIComponent(start)}&per_page=${pageSize}`
  pageSize = Math.min(pageSize * 3, 100)
  const what = `GitHub could not list the commits of ${start} in ${repo}`
  const answer = await ask('GitHub', what, url, githubJson)
  if (!isOk(answer)) fail(`${what} (${statusOf(answer)}).`)
  const page = parsed(answer)
  if (!Array.isArray(page) || page.length === 0) fail(`GitHub listed no commits for ${start} in ${repo}.`)
  for (const commit of page) {
    if (typeof commit?.sha !== 'string' || !/^[0-9a-f]{40}$/.test(commit.sha)) {
      fail(`GitHub returned a malformed commit for ${start} in ${repo}.`)
    }
    commits.set(commit.sha, commit)
  }
  return page[0].sha
}

// Anonymous pull token per image (the public ghcr.io token endpoint), then a HEAD on the tag's manifest.
const tokens = new Map()
async function pullToken(image) {
  if (!tokens.has(image)) {
    const url = `${ghcrBase}/token?scope=repository:${image}:pull&service=ghcr.io`
    const what = `ghcr.io gave no anonymous pull token for ${image}`
    const answer = await ask('ghcr.io', what, url)
    if (!isOk(answer)) fail(`${what} (HTTP ${answer.status}).`)
    const body = parsed(answer)
    if (typeof body?.token !== 'string' || body.token === '') fail(`ghcr.io sent no pull token for ${image}.`)
    tokens.set(image, body.token)
  }
  return tokens.get(image)
}
const registryHeaders = async image => ({ accept: manifestTypes, authorization: `Bearer ${await pullToken(image)}` })
async function hasImage(image, tag) {
  const url = `${ghcrBase}/v2/${image}/manifests/${tag}`
  const headers = await registryHeaders(image)
  const what = `cannot tell whether ghcr.io/${image}:${tag} is published`
  const { status } = await ask('ghcr.io', what, url, { method: 'HEAD', headers })
  if (status === 200) return true
  if (status === 404) return false
  return fail(`${what} (HTTP ${status}).`)
}
// A manifest or an image's config, as JSON; null when ghcr.io has none of that name.
async function registryJson(image, path) {
  const what = `cannot read ${path} of ghcr.io/${image}`
  // ghcr.io redirects a config to its storage; fetch does not send the token there.
  const init = { redirect: 'follow', headers: await registryHeaders(image) }
  const answer = await ask('ghcr.io', what, `${ghcrBase}/v2/${image}/${path}`, init)
  if (answer.status === 404) return null
  if (!isOk(answer)) fail(`${what} (HTTP ${answer.status}).`)
  return parsed(answer) ?? fail(`${what} (it is not JSON).`)
}
// Whether the image under this tag says, on every platform, that it was built from exactly this commit.
async function isBuiltFrom(image, tag, sha) {
  const top = await registryJson(image, `manifests/${tag}`)
  if (top === null) return false
  // An index also lists what the build says about itself, under no real platform.
  const builds = Array.isArray(top.manifests)
    ? await Promise.all(
        top.manifests.filter(m => m?.platform?.os === 'linux').map(m => registryJson(image, `manifests/${m.digest}`)),
      )
    : [top]
  const configs = await Promise.all(builds.map(build => build && registryJson(image, `blobs/${build.config?.digest}`)))
  return configs.length > 0 && configs.every(c => c?.config?.Labels?.['org.opencontainers.image.revision'] === sha)
}
// The tag under which both images of a commit are published, or null. The full commit names it. Commits published before that
// name existed have only the first 7 characters, which another commit can share: there the images themselves must name the commit.
async function publishedTag(sha) {
  const all = async test => (await Promise.all(images.map(test))).every(Boolean)
  const full = `sha-${sha}`
  if (await all(image => hasImage(image, full))) return full
  const old = `sha-${short(sha)}`
  return (await all(image => isBuiltFrom(image, old, sha))) ? old : null
}

async function isTag(name) {
  const what = `GitHub could not look up tag ${name} in ${repo}`
  const answer = await ask('GitHub', what, `${apiBase}/repos/${repo}/git/ref/tags/${name}`, githubJson)
  if (answer.status === 404) return false
  if (!isOk(answer)) fail(`${what} (${statusOf(answer)}).`)
  return true
}

// First-parent history, newest first: the commits main was actually at, each of which published its own images.
const cliFollowsImage = ref === 'main' || (await isTag(ref))
const tip = await loadHistory(ref)
let sha = tip
let picked = null
let imageTag = null
let walked = 0
while (walked < Number(walkLimit)) {
  if (!commits.has(sha)) await loadHistory(sha)
  walked += 1
  imageTag = await publishedTag(sha)
  if (imageTag !== null) {
    picked = sha
    break
  }
  const parent = commits.get(sha).parents?.[0]?.sha
  if (typeof parent !== 'string') break
  sha = parent
}
if (picked === null) {
  fail(
    `none of the newest ${plural(walked, 'first-parent commit')} of ${ref} has both ghcr.io/${images[0]} and ` +
      `ghcr.io/${images[1]} sha- images. Images publish about 5 minutes after a push to main: retry then, or ` +
      'install the latest release (unset KOVO_INSTALL_REF).',
  )
}

const skipped = walked - 1
if (picked === tip) {
  process.stdout.write(`${tip}\n${JSON.stringify({ kind: 'exact', imageTag })}\n`)
} else if (cliFollowsImage) {
  say(
    `skipped ${plural(skipped, 'newer commit')} on ${ref} whose server images are still building; ` +
      `installing ${short(picked)} (CLI and server from the same commit)`,
  )
  const behind = JSON.stringify({ newestCommit: tip, skipped })
  process.stdout.write(`${picked}\n${JSON.stringify({ kind: 'exact', imageTag })}\n${behind}\n`)
} else {
  say(
    `warning: ${ref} (${short(tip)}) has no published server image, so the server is older than the CLI: ` +
      `it runs ${imageTag}, the nearest ancestor with images (${plural(skipped, 'commit')} older).`,
  )
  process.stdout.write(`${tip}\n${JSON.stringify({ kind: 'nearest_image', imageTag, imageCommit: picked })}\n`)
}
PICK_JS
  # From here on every download is from GitHub: it gets the script's retry rule, and the script prints why one failed.
  fetch() { NODE_USE_ENV_PROXY=1 "$NODE_BIN_DIR/node" "$STAGE/pick-commit.mjs" download "$1" "$2"; }
  say "looking up the newest commit of ${REF} with published server images"
  PICK="$(NODE_USE_ENV_PROXY=1 "$NODE_BIN_DIR/node" "$STAGE/pick-commit.mjs" pick "$REF" "$GITHUB_REPO" "$GITHUB_API_URL" \
    "$GHCR_URL" "$IMAGE_WALK_MAX_COMMITS")" || exit 1
  COMMIT="$(printf '%s\n' "$PICK" | sed -n 1p)"
  SERVER_JSON="$(printf '%s\n' "$PICK" | sed -n 2p)"
  BEHIND_JSON="$(printf '%s\n' "$PICK" | sed -n 3p)"
  printf '%s\n' "$COMMIT" | grep -Eq '^[0-9a-f]{40}$' || die "could not pick a commit of ${REF} (got '${COMMIT}')."
  INSTALL_LABEL="${REF} @ $(printf '%s' "$COMMIT" | cut -c 1-12)"
  say "downloading Kovo CLI at ${INSTALL_LABEL} (about ${CLI_SOURCE_MB} MB; this can take several minutes on a slow connection)"
  fetch "${CLI_BASE_URL}/${GITHUB_REPO}/tar.gz/${COMMIT}" "$STAGE/kovo-src.tar.gz" || exit 1
  mkdir -p "$STAGE/src-extract"
  extract_tgz "$STAGE/kovo-src.tar.gz" "$STAGE/src-extract" || die 'could not extract the Kovo source tarball.'
  SRC_ROOT=''
  for entry in "$STAGE"/src-extract/*; do
    [ -d "$entry" ] || continue
    [ -z "$SRC_ROOT" ] || die 'unexpected Kovo source tarball layout (more than one top-level directory).'
    SRC_ROOT="$entry"
  done
  [ -n "$SRC_ROOT" ] || die 'the Kovo source tarball is empty.'
  CLI_SRC="$SRC_ROOT/packages/cli"
  [ -f "$CLI_SRC/bin/kovo.mjs" ] && [ -f "$CLI_SRC/src/cli.mjs" ] \
    || die "ref ${REF} has no packages/cli (is it a Kovo ref?)."
  # What `kovo guide` prints, as the npm package brings it. A ref from before that command has no guide.md.
  if [ -f "$SRC_ROOT/docs/llms-install/guide.md" ]; then
    mkdir "$CLI_SRC/guide"
    for page in "$SRC_ROOT"/docs/llms-install/*.md; do
      [ "${page##*/}" = 'INVENTORY.md' ] || cp "$page" "$CLI_SRC/guide/" || die "could not copy the guide page ${page##*/}."
    done
  fi
fi

# ---------------------------------------------------------------------------------------------------------------
# Swap the new runtime + CLI into place
# ---------------------------------------------------------------------------------------------------------------
mkdir -p "$RUNTIME_DIR" "$BIN_DIR"
# A system-Node install also drops an older private runtime, so the shim never runs a stale copy.
rm -rf "$NODE_DIR" "$CLI_DIR"
[ -n "$SYSTEM_NODE" ] || mv "$STAGE/node-extract/$NODE_DIST" "$NODE_DIR"
mv "$CLI_SRC" "$CLI_DIR"
if [ -n "$REF" ]; then
  printf '%s\n' "$REF" > "$CLI_DIR/.install-ref"
  # Install metadata for `kovo --version` and the server image pin (REF passed check_ref, COMMIT is 40 hex and
  # SERVER_JSON is the picker's own JSON.stringify: no escaping needed). An npm install needs none: it pins v<version>.
  # `behind` makes `kovo setup --json` and `kovo status --json` report the newer commits this install skipped.
  BEHIND_MEMBER=''
  [ -z "$BEHIND_JSON" ] || BEHIND_MEMBER=",\"behind\":${BEHIND_JSON}"
  printf '{"ref":"%s","commit":"%s","server":%s%s}\n' "$REF" "$COMMIT" "$SERVER_JSON" "$BEHIND_MEMBER" > "$CLI_DIR/install.json"
fi

# ---------------------------------------------------------------------------------------------------------------
# 3. Shim + PATH
# ---------------------------------------------------------------------------------------------------------------
sh_quote() { printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"; }
NODE_MIN_MAJOR="${NODE_MIN_VERSION%%.*}"
NODE_MIN_REST="${NODE_MIN_VERSION#*.}"
NODE_MIN_MINOR="${NODE_MIN_REST%%.*}"
NODE_MIN_PATCH="${NODE_MIN_REST#*.}"
{
  printf '%s\n' '#!/bin/sh' \
    '# Kovo CLI shim (written by the Kovo installer): runs the CLI in ~/.kovo with the private Node runtime when present,' \
    '# otherwise with the system Node the installer found (empty when it downloaded the private runtime), otherwise with' \
    '# the `node` on PATH: a system update can remove the folder the found Node was in.'
  printf 'SYSTEM_NODE=%s\n' "$(sh_quote "$SYSTEM_NODE")"
  if [ -n "$REF" ]; then
    printf "REINSTALL='https://raw.githubusercontent.com/%s/%s/install/install.sh | KOVO_INSTALL_REF=%s sh'\n" \
      "$GITHUB_REPO" "$REF" "$REF"
  else
    printf "REINSTALL='https://raw.githubusercontent.com/%s/%s/install/install.sh | sh'\n" \
      "$GITHUB_REPO" "$REINSTALL_REF"
  fi
  printf "NODE_MIN='%s'\n" "$NODE_MIN_VERSION"
  printf "NODE_OK='var v=process.versions.node.split(\".\").map(Number),m=[%s,%s,%s];" \
    "$NODE_MIN_MAJOR" "$NODE_MIN_MINOR" "$NODE_MIN_PATCH"
  printf "for(var i=0;i<3;i++){if(v[i]>m[i])process.exit(0);if(v[i]<m[i])process.exit(1)}'\n"
  cat <<'SHIM'
KOVO_ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
if [ -x "$KOVO_ROOT/runtime/node/bin/node" ]; then
  exec "$KOVO_ROOT/runtime/node/bin/node" "$KOVO_ROOT/cli/bin/kovo.mjs" "$@"
fi
for node in "$SYSTEM_NODE" "$(command -v node 2>/dev/null)"; do
  if [ -n "$node" ] && [ -x "$node" ] && "$node" -e "$NODE_OK" >/dev/null 2>&1; then
    exec "$node" "$KOVO_ROOT/cli/bin/kovo.mjs" "$@"
  fi
done
FETCH='curl -fsSL'
if ! command -v curl >/dev/null 2>&1 && command -v wget >/dev/null 2>&1; then FETCH='wget -qO-'; fi
# Without Node.js nothing else can answer an agent: the one envelope it reads on stdout. No path is in it, so no value in
# it needs escaping (REINSTALL holds a checked repo and ref).
for arg in "$@"; do
  [ "$arg" = '--json' ] || continue
  message="The Node.js that runs Kovo is missing or older than $NODE_MIN. Re-run the Kovo installer: it keeps your setup and data."
  printf '{"schemaVersion":"kovo.agent/v1","command":"kovo","status":"env_missing","exitCode":4,"data":{"message":"%s"},' "$message"
  printf '"warnings":[],"remediation":[{"code":"next_step","message":"%s","command":"%s"}],' \
    'Re-run the Kovo installer, then run the same kovo command again' "$FETCH $REINSTALL -s -- --no-setup"
  printf '"telemetry":{"durationMs":0,"runId":null}}\n'
  exit 4
done
printf 'kovo: Node.js %s is missing or older than %s; re-run the Kovo installer: %s %s\n' \
  "${SYSTEM_NODE:-$KOVO_ROOT/runtime/node/bin/node}" "$NODE_MIN" "$FETCH" "$REINSTALL" >&2
exit 1
SHIM
} > "$BIN_DIR/kovo.tmp"
chmod 755 "$BIN_DIR/kovo.tmp"
mv "$BIN_DIR/kovo.tmp" "$BIN_DIR/kovo"

MARK_BEGIN='# >>> kovo >>>'
MARK_END='# <<< kovo <<<'
# Remember an rc file this installer makes, so `kovo uninstall` can delete it when nothing else is in it.
record_created() { # <rc file>
  [ -e "$1" ] || [ -L "$1" ] || printf '%s\n' "$1" >> "$KOVO_DIR/created-rc-files"
}
# The rules for the user's shell files are those of packages/cli/src/install-layout.mjs: a file is changed only when Kovo's marks in
# it are in order, in one step, and a file that has to stay as it is stops nothing (tests/shell-file-marks.test.mjs runs both).

# The sed lines that delete every Kovo block of a file, each with the empty line an install put before it. Fails when a mark is
# without its other one: then nobody can tell which lines are Kovo's.
kovo_lines() { # <rc file>
  LC_ALL=C awk -v b="$MARK_BEGIN" -v e="$MARK_END" '
    { line = $0; sub(/^[ \t\r]+/, "", line); sub(/[ \t\r]+$/, "", line) }
    line == b { if (start) bad = 1; start = (NR > 1 && last == "") ? NR - 1 : NR }
    line == e { if (start) print start "," NR "d"; else bad = 1; start = 0 }
    { last = $0 }
    END { if (bad || start) exit 1 }' "$1"
}
owner_of() { ls -ldn "$1" | awk '{ print $3, $4 }'; }
replace_rc() { # <rc file> <file with its new text>: keeps its rights and its owner, and a link to it stays a link
  target="$1"
  while [ -L "$target" ]; do
    link="$(readlink "$target")" || return 1
    case "$link" in /*) target="$link" ;; *) target="$(dirname "$target")/$link" ;; esac
  done
  next="$(dirname "$target")/.kovo-rc.$$"
  if cp -p "$target" "$next" && cat "$2" > "$next" && [ "$(owner_of "$next")" = "$(owner_of "$target")" ] \
    && mv -f "$next" "$target"; then return 0; fi
  rm -f "$next"
  return 1
}
LEFT_RC_FILES=''
leave_rc() { # <rc file> <path line> <why>
  say "warning: ${1} was left as it is: ${3}. To have kovo on PATH in new terminals, put this line at its top yourself:"
  say "    ${2}"
  LEFT_RC_FILES="${LEFT_RC_FILES}|${1}|"
}
add_path_block() { # <rc file> <path line> [top]
  rc="$1"
  block="$STAGE/rc-block"
  text="$STAGE/rc-text"
  printf '%s\n%s\n%s\n' "$MARK_BEGIN" "$2" "$MARK_END" > "$block"
  if [ ! -e "$rc" ]; then
    if mkdir -p "$(dirname "$rc")" && record_created "$rc" && cat "$block" >> "$rc"; then
      say "added ~/.kovo/bin to PATH in ${rc}"
    else
      leave_rc "$rc" "$2" 'it cannot be written'
    fi
    return 0
  fi
  if [ ! -f "$rc" ] || [ ! -r "$rc" ] || [ ! -w "$rc" ]; then
    leave_rc "$rc" "$2" 'it is not a file that can be read and written'
    return 0
  fi
  if ! ours="$(kovo_lines "$rc")"; then
    leave_rc "$rc" "$2" "the Kovo marks in it (${MARK_BEGIN} and ${MARK_END}) are not in order"
    return 0
  fi
  case "${3:-end}:$ours" in
    end:?* | top:1,*)
      say "reusing the Kovo PATH entry an earlier install added to ${rc} (left unchanged)"
      return 0
      ;;
    end:) { cat "$rc" && { [ ! -s "$rc" ] || printf '\n'; } && cat "$block"; } > "$text" || die "could not write ${text}." ;;
    top:) cat "$block" "$rc" > "$text" || die "could not write ${text}." ;;
    # An older install put its block at the end: it moves.
    *) { cat "$block" && LC_ALL=C sed "$ours" "$rc"; } > "$text" || die "could not write ${text}." ;;
  esac
  if replace_rc "$rc" "$text"; then
    say "added ~/.kovo/bin to PATH in ${rc}"
  else
    leave_rc "$rc" "$2" 'it could not be replaced'
  fi
}

POSIX_LINE='export PATH="$HOME/.kovo/bin:$PATH"'
# Login shells (`bash -lc`, `sh -l`, desktop sessions, ssh) read ~/.profile unless ~/.bash_profile shadows it.
add_path_block "$HOME/.profile" "$POSIX_LINE"
RC_FILE="$HOME/.profile"
LOGIN_SHELL="$(basename "${SHELL:-sh}")"
if [ -f "$HOME/.bash_profile" ] || { [ "$LOGIN_SHELL" = 'bash' ] && [ "$NODE_OS" = 'darwin' ]; }; then
  add_path_block "$HOME/.bash_profile" "$POSIX_LINE"
fi
if [ "$LOGIN_SHELL" = 'bash' ] || [ -f "$HOME/.bashrc" ]; then
  # ~/.bashrc usually starts with `case $- in *i*) ;; *) return;; esac`: anything after it is invisible to non-interactive shells.
  add_path_block "$HOME/.bashrc" "$POSIX_LINE" top
  [ "$LOGIN_SHELL" = 'bash' ] && RC_FILE="$HOME/.bashrc"
fi
ZDIR="${ZDOTDIR:-$HOME}"
if [ "$LOGIN_SHELL" = 'zsh' ] || [ -f "$ZDIR/.zshrc" ] || [ -f "$ZDIR/.zprofile" ]; then
  add_path_block "$ZDIR/.zprofile" "$POSIX_LINE"
  add_path_block "$ZDIR/.zshrc" "$POSIX_LINE"
  [ "$LOGIN_SHELL" = 'zsh' ] && RC_FILE="$ZDIR/.zshrc"
fi
if [ "$LOGIN_SHELL" = 'fish' ]; then
  RC_FILE="$HOME/.config/fish/conf.d/kovo.fish"
  add_path_block "$RC_FILE" 'fish_add_path -g "$HOME/.kovo/bin"'
fi

if [ -n "$SYSTEM_NODE" ]; then
  say "installed Kovo CLI (${INSTALL_LABEL}) into ${KOVO_DIR}, running on your Node.js v${SYSTEM_NODE_VERSION}"
else
  say "installed Kovo CLI (${INSTALL_LABEL}) with Node.js v${NODE_VERSION} into ${KOVO_DIR}"
fi
if [ -f "$CLI_DIR/guide/guide.md" ]; then
  say 'coding agents: go on with the guide of this Kovo, unless you have read it already (then do not open it again):'
  say '    ~/.kovo/bin/kovo guide'
else
  # An older Kovo has no `kovo guide`: its guide is on the web.
  if [ -n "$REF" ]; then GUIDE_REF="$COMMIT"; else GUIDE_REF="$REINSTALL_REF"; fi
  say 'coding agents: go on with the guide for this version:'
  say "    https://raw.githubusercontent.com/${GITHUB_REPO}/${GUIDE_REF}/docs/llms-install.md"
fi
say 'to use kovo in this terminal right now, run:'
say "    export PATH=\"\$HOME/.kovo/bin:\$PATH\""
case "$LEFT_RC_FILES" in
  *"|${RC_FILE}|"*) say "(new terminals need that line in ${RC_FILE}, which this installer left as it is)" ;;
  *) say "(new terminals pick it up from ${RC_FILE})" ;;
esac
say "kovo is installed at ${BIN_DIR}/kovo: agents and scripts can call that absolute path right away"

if [ "$RUN_SETUP" = '0' ]; then
  say 'skipping setup (--no-setup). Next: kovo setup'
  exit 0
fi

# Pass every argument except --no-setup through to `kovo setup`.
for arg in "$@"; do
  shift
  [ "$arg" = '--no-setup' ] || set -- "$@" "$arg"
done
cleanup
trap - EXIT
PATH="$BIN_DIR:$PATH"
export PATH
exec "$BIN_DIR/kovo" setup "$@"
