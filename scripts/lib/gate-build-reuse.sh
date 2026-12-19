# shellcheck shell=bash
# Warm-slot build/ reuse for scripts/worker-gate.sh (GATE-25S-FIX: a). Warm gate slots keep build/ across reuse
# (`git clean -fdx -e /.kovo -e /build`, scripts/lib/remote-checkout-enter.sh + warm-gate-worktree-pool.mts), so a
# kept build/ must prove it was built from exactly this checkout's build inputs before the gate trusts it:
#   build_reuse_check   before the prebuild decision: a real build/ directory stays only when it is complete
#                       (build/server/server.js + build/client) AND its stamp BUILD_INPUTS_STAMP equals this
#                       checkout's `node scripts/lib/build-inputs.mts --digest`; any other build/ is wiped, so the
#                       gate rebuilds cleanly (fail closed: no digest = no reuse). A build/ SYMLINK is the remote
#                       shared build (remote-bundle-fetch.mts remoteSharedBuildLinkLines), validated by its own
#                       commit stamp and never touched here.
#   build_reuse_stamp   after a successful `npm run build` into a real build/ directory: record the digest.
BUILD_INPUTS_STAMP="build/.kovo-build-inputs.sha256"
BUILD_INPUTS_DIGEST=""

build_reuse_check() {
  [[ ! -L build ]] || return 0
  # Digested before any build: build_reuse_stamp records the inputs a fresh build starts from.
  BUILD_INPUTS_DIGEST="$(node scripts/lib/build-inputs.mts --digest 2>/dev/null)" || BUILD_INPUTS_DIGEST=""
  [[ -e build ]] || return 0
  local stamp="" why
  [[ -f "$BUILD_INPUTS_STAMP" ]] && stamp="$(<"$BUILD_INPUTS_STAMP")"
  if [[ -z "$BUILD_INPUTS_DIGEST" ]]; then why="no build-input digest (dirty / untracked build input)"
  elif [[ -z "$stamp" ]]; then why="no build-input stamp"
  elif [[ "$stamp" != "$BUILD_INPUTS_DIGEST" ]]; then why="build inputs changed"
  elif [[ ! -f build/server/server.js || ! -d build/client ]]; then why="incomplete build/"
  else
    echo "prebuild: build/ reused (build inputs unchanged: ${BUILD_INPUTS_DIGEST:0:12})"
    return 0
  fi
  echo "prebuild: build/ discarded (${why}); rebuilding cleanly"
  rm -rf -- build
}

build_reuse_stamp() {
  [[ -n "$BUILD_INPUTS_DIGEST" && -d build && ! -L build ]] || return 0
  printf '%s\n' "$BUILD_INPUTS_DIGEST" >"$BUILD_INPUTS_STAMP.tmp" && mv -f -- "$BUILD_INPUTS_STAMP.tmp" "$BUILD_INPUTS_STAMP"
}
