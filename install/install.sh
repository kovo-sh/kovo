#!/bin/sh
# Kovo installer for macOS (arm64/x64) and Linux (x64/arm64). No sudo; uses your Node when it is new enough.
#
#   curl -fsSL https://kovo.sh/install.sh | sh
#   curl -fsSL https://kovo.sh/install.sh | sh -s -- --no-setup
#
# What it does, all inside ~/.kovo:
#   1. reuses the `node` on PATH when it is >= NODE_MIN_VERSION; otherwise downloads the pinned Node LTS from
#      nodejs.org, checks its SHA-256 against the hash pinned below AND the official SHASUMS256.txt, and installs it
#      to ~/.kovo/runtime/node;
#   2. installs the Kovo CLI to ~/.kovo/cli. Default: `@kovo-sh/cli` from https://registry.npmjs.org at the exact
#      version of its `latest` dist-tag, with that Node's own npm (--ignore-scripts, npm's sha512 integrity check, then
#      `npm audit signatures`). With KOVO_INSTALL_REF=<tag or branch> (testers): packages/cli from that GitHub ref's
#      source tarball instead. Each case has one path: a failed install stops, it never falls back to the other;
#   3. writes the ~/.kovo/bin/kovo shim and adds ~/.kovo/bin to PATH (one marked block) in your login profile
#      (~/.profile, plus ~/.bash_profile / ~/.zprofile where used) and at the TOP of ~/.bashrc, before its
#      interactive-only guard, so non-interactive agent shells and `bash -lc` find `kovo` too;
#   4. runs `kovo setup` (skip with --no-setup). Any other arguments are passed through to `kovo setup`.
set -eu

# The CLI's own minimum (packages/cli/package.json `engines.node`; tests/cli-installer.test.ts pins them equal).
NODE_MIN_VERSION='20.11.0'
NODE_VERSION='24.24.0'
# Pinned SHA-256 per platform for node-v24.24.0 (from https://nodejs.org/dist/v24.24.0/SHASUMS256.txt).
NODE_SHA256_DARWIN_ARM64='a729e07b7a04780eaf657544ab0a6d6c25a64a06f835cbc4caf50d9fe4126e14'
NODE_SHA256_DARWIN_X64='584e8ea7a28ae61bd74d550c23883026b6febf7c0def35588a0ff62128875272'
NODE_SHA256_LINUX_ARM64='b6f6681e3560e4d61ffbcd6686e25640624276f4b6b28015647bbeee0fb9a5a8'
NODE_SHA256_LINUX_X64='dde10a3a9dc4b3a942ecd0aef322dd9ed3ad869eebe7988cfba8101efd6ea937'

GITHUB_REPO='kovo-sh/kovo'
NODE_BASE_URL='https://nodejs.org/dist'
CLI_BASE_URL='https://codeload.github.com'
NPM_REGISTRY='https://registry.npmjs.org'
CLI_PACKAGE='@kovo-sh/cli'
CLI_PACKAGE_ESCAPED='@kovo-sh%2fcli'
# `npm audit signatures` verifies registry signatures and provenance attestations from npm 9.5.0 on.
NPM_AUDIT_MIN_VERSION='9.5.0'
CURL_PROTO='=https'

# Test-only overrides (tests/cli-installer.test.ts). They are honored ONLY when every overridden URL is a loopback
# http://127.0.0.1 fixture server, so a real install can never be redirected or have its pinned hash replaced.
if [ -n "${KOVO_INSTALL_TEST_NODE_BASE_URL:-}${KOVO_INSTALL_TEST_CLI_BASE_URL:-}${KOVO_INSTALL_TEST_NPM_REGISTRY_URL:-}${KOVO_INSTALL_TEST_NODE_SHA256:-}" ]; then
  for url in "${KOVO_INSTALL_TEST_NODE_BASE_URL:-}" "${KOVO_INSTALL_TEST_CLI_BASE_URL:-}" "${KOVO_INSTALL_TEST_NPM_REGISTRY_URL:-}"; do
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
need tar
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

case "$NODE_OS-$NODE_ARCH" in
  darwin-arm64) NODE_SHA256="$NODE_SHA256_DARWIN_ARM64" ;;
  darwin-x64) NODE_SHA256="$NODE_SHA256_DARWIN_X64" ;;
  linux-arm64) NODE_SHA256="$NODE_SHA256_LINUX_ARM64" ;;
  linux-x64) NODE_SHA256="$NODE_SHA256_LINUX_X64" ;;
esac
if [ -n "${KOVO_INSTALL_TEST_NODE_SHA256:-}" ]; then NODE_SHA256="$KOVO_INSTALL_TEST_NODE_SHA256"; fi

NODE_DIST="node-v${NODE_VERSION}-${NODE_OS}-${NODE_ARCH}"
NODE_TARBALL="${NODE_DIST}.tar.gz"

# ---------------------------------------------------------------------------------------------------------------
# Staging (inside ~/.kovo so the final moves stay on one filesystem; removed on any exit)
# ---------------------------------------------------------------------------------------------------------------
mkdir -p "$KOVO_DIR"
chmod 700 "$KOVO_DIR"
STAGE="$KOVO_DIR/.install-tmp.$$"
rm -rf "$STAGE"
mkdir -p "$STAGE"
cleanup() { rm -rf "$STAGE"; }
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

SYSTEM_NODE=''
SYSTEM_NODE_VERSION=''
if command -v node >/dev/null 2>&1; then
  found_version="$(node -p process.versions.node 2>/dev/null || true)"
  if version_at_least "$found_version" "$NODE_MIN_VERSION"; then
    # The real binary, not a version-manager shim that could pick another Node later.
    SYSTEM_NODE="$(node -p process.execPath 2>/dev/null || true)"
    case "$SYSTEM_NODE" in
      /*) [ -x "$SYSTEM_NODE" ] && SYSTEM_NODE_VERSION="$found_version" || SYSTEM_NODE='' ;;
      *) SYSTEM_NODE='' ;;
    esac
    # The npm path installs with the npm that ships beside that Node; without one, use the pinned runtime (it has npm).
    if [ -n "$SYSTEM_NODE" ] && [ -z "${KOVO_INSTALL_REF:-}" ] && [ ! -x "$(dirname "$SYSTEM_NODE")/npm" ]; then
      say "your Node.js v${SYSTEM_NODE_VERSION} at ${SYSTEM_NODE} has no npm beside it; using Kovo's own Node.js"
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
say "downloading Node.js v${NODE_VERSION} (${NODE_OS}-${NODE_ARCH})"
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
tar -xzf "$STAGE/$NODE_TARBALL" -C "$STAGE/node-extract" || die "could not extract ${NODE_TARBALL}."
[ -x "$STAGE/node-extract/$NODE_DIST/bin/node" ] || die "${NODE_TARBALL} has no ${NODE_DIST}/bin/node."
STAGED_NODE_VERSION="$("$STAGE/node-extract/$NODE_DIST/bin/node" --version 2>/dev/null || true)"
[ "$STAGED_NODE_VERSION" = "v${NODE_VERSION}" ] \
  || die "downloaded Node reports '${STAGED_NODE_VERSION}', expected v${NODE_VERSION}."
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

  # The npm that ships with the chosen Node, run with that Node first on PATH (npm's `#!/usr/bin/env node`).
  npm_run() { PATH="$NODE_BIN_DIR:$PATH" "$NODE_BIN_DIR/npm" "$@"; }
  NPM_VERSION="$(npm_run --version 2>/dev/null)" || die "could not run npm (${NODE_BIN_DIR}/npm --version)."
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
  INSTALL_LABEL="$REF"
  REINSTALL_REF="$REF"
  say "downloading Kovo CLI at ${REF}"
  fetch "${CLI_BASE_URL}/${GITHUB_REPO}/tar.gz/${REF}" "$STAGE/kovo-src.tar.gz" \
    || die "could not download ${CLI_BASE_URL}/${GITHUB_REPO}/tar.gz/${REF} (does that tag/branch exist?)"
  mkdir -p "$STAGE/src-extract"
  tar -xzf "$STAGE/kovo-src.tar.gz" -C "$STAGE/src-extract" || die 'could not extract the Kovo source tarball.'
  SRC_ROOT=''
  for entry in "$STAGE"/src-extract/*; do
    [ -d "$entry" ] || continue
    [ -z "$SRC_ROOT" ] || die 'unexpected Kovo source tarball layout (more than one top-level directory).'
    SRC_ROOT="$entry"
  done
  [ -n "$SRC_ROOT" ] || die 'the Kovo source tarball is empty.'
  # GitHub (git archive) tarballs carry the commit id in their first pax header as `comment=<40 hex>`.
  if command -v gzip >/dev/null 2>&1; then
    COMMIT="$(gzip -dc "$STAGE/kovo-src.tar.gz" 2>/dev/null | head -c 2048 | LC_ALL=C tr -c '0-9a-z=' '\n' \
      | sed -n 's/^comment=\([0-9a-f]\{40\}\)$/\1/p' | head -n 1)" || COMMIT=''
  fi
  CLI_SRC="$SRC_ROOT/packages/cli"
  [ -f "$CLI_SRC/bin/kovo.mjs" ] && [ -f "$CLI_SRC/src/cli.mjs" ] \
    || die "ref ${REF} has no packages/cli (is it a Kovo ref?)."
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
  # Install metadata for `kovo --version` (REF passed check_ref, COMMIT is hex or empty: no JSON escaping needed).
  # An npm install needs none: its package.json version is the whole story.
  printf '{"ref":"%s","commit":"%s"}\n' "$REF" "$COMMIT" > "$CLI_DIR/install.json"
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
    '# Kovo CLI shim (written by install.sh): runs the CLI in ~/.kovo with the private Node runtime when present,'
  printf '%s\n' '# otherwise with the system Node the installer found (empty when it downloaded the private runtime).'
  printf 'SYSTEM_NODE=%s\n' "$(sh_quote "$SYSTEM_NODE")"
  if [ -n "$REF" ]; then
    printf "REINSTALL='curl -fsSL https://raw.githubusercontent.com/%s/%s/install/install.sh | KOVO_INSTALL_REF=%s sh'\n" \
      "$GITHUB_REPO" "$REF" "$REF"
  else
    printf "REINSTALL='curl -fsSL https://raw.githubusercontent.com/%s/%s/install/install.sh | sh'\n" \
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
if [ -n "$SYSTEM_NODE" ] && [ -x "$SYSTEM_NODE" ] && "$SYSTEM_NODE" -e "$NODE_OK" >/dev/null 2>&1; then
  exec "$SYSTEM_NODE" "$KOVO_ROOT/cli/bin/kovo.mjs" "$@"
fi
printf 'kovo: Node.js %s is missing or older than %s; re-run the Kovo installer: %s\n' \
  "${SYSTEM_NODE:-$KOVO_ROOT/runtime/node/bin/node}" "$NODE_MIN" "$REINSTALL" >&2
exit 1
SHIM
} > "$BIN_DIR/kovo.tmp"
chmod 755 "$BIN_DIR/kovo.tmp"
mv "$BIN_DIR/kovo.tmp" "$BIN_DIR/kovo"

MARK_BEGIN='# >>> kovo >>>'
MARK_END='# <<< kovo <<<'
add_path_block() { # <rc file> <path line>: append a block (profiles and fish have no interactive guard)
  rc="$1"
  if [ -f "$rc" ] && grep -qF "$MARK_BEGIN" "$rc"; then
    say "reusing the Kovo PATH entry an earlier install added to ${rc} (left unchanged)"
    return 0
  fi
  mkdir -p "$(dirname "$rc")"
  {
    [ -s "$rc" ] && printf '\n'
    printf '%s\n%s\n%s\n' "$MARK_BEGIN" "$2" "$MARK_END"
  } >> "$rc"
  say "added ~/.kovo/bin to PATH in ${rc}"
}

# ~/.bashrc usually starts with `case $- in *i*) ;; *) return;; esac`: anything appended after it is invisible to
# non-interactive shells. Put the block on the first line instead, moving an older appended Kovo block if present.
prepend_path_block() { # <rc file> <path line>
  rc="$1"
  if [ -f "$rc" ] && [ "$(head -n 1 "$rc")" = "$MARK_BEGIN" ]; then
    say "reusing the Kovo PATH entry an earlier install added to ${rc} (left unchanged)"
    return 0
  fi
  if [ -f "$rc" ] && grep -qxF "$MARK_BEGIN" "$rc" && ! grep -qxF "$MARK_END" "$rc"; then
    say "warning: ${rc} has an unterminated Kovo PATH block; leaving it untouched"
    return 0
  fi
  tmp="$STAGE/rc.$$"
  {
    printf '%s\n%s\n%s\n' "$MARK_BEGIN" "$2" "$MARK_END"
    if [ -f "$rc" ]; then
      awk -v b="$MARK_BEGIN" -v e="$MARK_END" '$0 == b { skip = 1; next } skip && $0 == e { skip = 0; next } !skip' "$rc"
    fi
  } > "$tmp"
  # Rewrite in place (keeps the file's mode, owner and any symlink).
  cat "$tmp" > "$rc"
  rm -f "$tmp"
  say "added ~/.kovo/bin to PATH at the top of ${rc}"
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
  prepend_path_block "$HOME/.bashrc" "$POSIX_LINE"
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
say 'to use kovo in this terminal right now, run:'
say "    export PATH=\"\$HOME/.kovo/bin:\$PATH\""
say "(new terminals pick it up from ${RC_FILE})"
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
