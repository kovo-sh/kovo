/**
 * remote-bundle-fetch: shared primitives for transient git-bundle fetches and the shared remote `build/` (BH7-11).
 *
 * Transient fetches: every `git fetch <bundle>` the pool runs (remote gate / job `in.bundle`, the local job pull-back,
 * sync-remote-main's post-merge bundle) carries `-c gc.auto=0 -c maintenance.auto=false`, so a fetch never fires
 * an auto `git gc` / `git maintenance run --auto` storm mid-gate. The long-lived remote checkout is instead gc'd by
 * sync-remote-main's apply script, detached and low priority (REMOTE_DEFERRED_GC_SH), once per main advance.
 *
 * Shared remote build/: sync-remote-main ships the coordinator's build/ (valid for the synced tip) into a fresh
 * versioned dir `<repo>/.kovo/builds/<id>` (stamp written before it is published) and atomically re-points the
 * `<repo>/build` symlink at it (remoteBuildInstallLines). A remote gate resolves that symlink ONCE, reads the stamp
 * of the resolved dir and links the resolved dir itself (remoteSharedBuildLinkLines), so a later install never swaps
 * a bundle under a running gate. Old dirs are pruned unless current, just replaced, or still linked by a live gate
 * worktree under the node's scratch root. The stamp is reused for the gated SHA itself or a verified ancestor with no
 * build-input change since; any other stamp fails closed: the gate worktree builds its own build/.
 */
import { BUILD_INPUT_RE_SRC } from './build-inputs.mts'
import { shellQuote } from './pool-remote-run.mts'

/** Bundle stamp (`build/.kovo-build-sha`: full sha the build/ was produced from). */
export const BUILD_SHA_STAMP = 'build/.kovo-build-sha'
/** Versioned remote build dirs, relative to the checkout root (inside the gitignored `.kovo/`). */
const REMOTE_BUILDS_DIR = '.kovo/builds'

/** git global options for a transient bundle fetch: no auto gc / maintenance spawned by the fetch. */
export const TRANSIENT_FETCH_GIT_CONFIG: readonly string[] = Object.freeze([
  '-c',
  'gc.auto=0',
  '-c',
  'maintenance.auto=false',
])
/** The same options as one POSIX sh word list (only static, shell-safe tokens). */
export const TRANSIENT_FETCH_GIT_CONFIG_SH = TRANSIENT_FETCH_GIT_CONFIG.join(' ')

/** execFile argv (`git ...`) for a quiet, forced, tagless transient fetch of `bundle` into `repoDir`. */
export function transientBundleFetchArgv(
  repoDir: string,
  bundle: string,
  refspecs: readonly string[],
): string[] {
  return [
    '-C',
    repoDir,
    ...TRANSIENT_FETCH_GIT_CONFIG,
    'fetch',
    '--quiet',
    '--no-tags',
    '--force',
    bundle,
    ...refspecs,
  ]
}

/** Remote sh line: fetch "$REMOTE_TMP/in.bundle" into "$REMOTE_REPO" (refspecs are shell-quoted here). */
export function remoteInBundleFetchLine(refspecs: readonly string[]): string {
  const specs = refspecs.map(shellQuote).join(' ')
  return `git -C "$REMOTE_REPO" ${TRANSIENT_FETCH_GIT_CONFIG_SH} fetch --quiet --no-tags --force "$REMOTE_TMP/in.bundle" ${specs}`
}

/** Detached low-priority `git gc --auto` of the checkout (cwd), run by sync-remote-main after an applied sync. */
export const REMOTE_DEFERRED_GC_SH =
  '$LP nohup git -c gc.autoDetach=false gc --auto --quiet </dev/null >/dev/null 2>&1 &'

/**
 * Remote gate sh lines (needs $REMOTE_REPO, $WT, $SHA; `set -eu` safe): link the shared build/ into the gate worktree
 * only when the stamp of the RESOLVED build dir is the gated SHA, or a full sha that git verifies as an ancestor of SHA
 * (`merge-base --is-ancestor`) with no build input (build-inputs.mts) changed in STAMP..SHA: the ancestor rule of
 * merge-stream.sh `build_stamp_matches` / merge-batch-build-cache.mts `buildReusable`. Fail closed (no link: the gate
 * rebuilds) on a malformed stamp, an unknown / non-ancestor commit, or a failing diff. The resolved dir is linked
 * (never `$REMOTE_REPO/build`), and re-checked after linking: a concurrent prune between resolve and link leaves no
 * link. Prints one `BUILD_REUSE=<linked|rebuild> stamp=<sha12|none>` line.
 */
export function remoteSharedBuildLinkLines(): string[] {
  const stamp = BUILD_SHA_STAMP.slice('build/'.length)
  const ancestor = 'git -C "$WT" merge-base --is-ancestor "$BUILD_STAMP" "$SHA" 2>/dev/null'
  const diff =
    'BUILD_DIFF=$(git -C "$WT" diff --name-only --no-renames "$BUILD_STAMP" "$SHA" 2>/dev/null)'
  const inputHit = `printf '%s\\n' "$BUILD_DIFF" | grep -Eq ${shellQuote(BUILD_INPUT_RE_SRC)}`
  return [
    'BUILD_DIR=$(cd "$REMOTE_REPO/build" 2>/dev/null && pwd -P || true)',
    `BUILD_STAMP=$({ [ -n "$BUILD_DIR" ] && head -n1 "$BUILD_DIR/${stamp}"; } 2>/dev/null | tr -d '[:space:]' || true)`,
    'BUILD_REUSE=rebuild',
    'if [ -n "$BUILD_STAMP" ] && [ -f "$BUILD_DIR/server/server.js" ] && [ -d "$BUILD_DIR/client" ] \\',
    '  && [ ! -e "$WT/build" ] && [ ! -L "$WT/build" ]; then',
    '  if [ "$BUILD_STAMP" = "$SHA" ]; then BUILD_REUSE=linked',
    `  elif printf '%s\\n' "$BUILD_STAMP" | grep -Eqx '[0-9a-f]{40}' && ${ancestor} \\`,
    `    && ${diff} && ! ${inputHit}; then BUILD_REUSE=linked`,
    '  fi',
    '  if [ "$BUILD_REUSE" = linked ]; then',
    '    ln -s "$BUILD_DIR" "$WT/build"',
    '    [ -f "$WT/build/server/server.js" ] || { rm -f "$WT/build"; BUILD_REUSE=rebuild; }',
    '  fi',
    'fi',
    `echo "BUILD_REUSE=$BUILD_REUSE stamp=$(printf '%s' "\${BUILD_STAMP:-none}" | cut -c1-12)"`,
  ]
}

/**
 * Remote sh lines (cwd = checkout root, `set -e`, `$LP` defined): unpack the shipped build tarball `tarball`
 * (members relative to the build root) into a fresh versioned dir, stamp it `targetSha`, atomically re-point
 * `build` at it, print `BUILD=<stamp>`, then prune unlinked old dirs (`BUILD_PRUNED=` / `BUILD_KEPT=` lines).
 * `tmpRoot` = the node's scratch root holding the gate dirs (`<tmpRoot>/kovo-remote-*` with `wt/build` links).
 */
export function remoteBuildInstallLines({
  tarball,
  targetSha,
  tmpRoot,
}: {
  tarball: string
  targetSha: string
  tmpRoot: string
}): string[] {
  const d = shellQuote(REMOTE_BUILDS_DIR)
  return [
    `B=${shellQuote(tarball)}; D=${d}; N="$D/${targetSha.slice(0, 12)}-$$"`,
    `trap 'rm -f "$B"; rm -rf "$N.tmp" "build.kovo-new.$$"' EXIT`,
    'mkdir -p "$D" "$N.tmp"',
    '$LP tar -xzf "$B" -C "$N.tmp" --no-same-owner',
    '[ -f "$N.tmp/server/server.js" ] && [ -d "$N.tmp/client" ] || { echo build_incomplete >&2; exit 9; }',
    `printf '%s\\n' ${shellQuote(targetSha)} > "$N.tmp/.kovo-build-sha"`,
    'mv "$N.tmp" "$N"',
    // The dir `build` pointed at until now stays (a gate may have resolved it a moment ago); a legacy real dir moves aside.
    'PREV=$(cd build 2>/dev/null && pwd -P || true)',
    'if [ -d build ] && [ ! -L build ]; then mv build "$D/legacy-$$"; PREV=$(cd "$D/legacy-$$" && pwd -P); fi',
    // `.gitignore`'s `/build/` matches directories only: keep the `build` symlink out of `git status` too.
    'X=$(git rev-parse --git-path info/exclude); mkdir -p "$(dirname "$X")"',
    'grep -qxF /build "$X" 2>/dev/null || echo /build >> "$X"',
    'ln -s "$N" "build.kovo-new.$$"',
    'mv -T "build.kovo-new.$$" build',
    'CUR=$(cd build && pwd -P)',
    `echo "BUILD=$(head -n1 build/.kovo-build-sha | tr -d '[:space:]')"`,
    `LINKS=$(find ${shellQuote(tmpRoot)} -mindepth 3 -maxdepth 3 -path '*/wt/build' -type l -exec readlink {} + 2>/dev/null || true)`,
    'for d in "$D"/*; do',
    '  [ -d "$d" ] || continue',
    '  r=$(cd "$d" && pwd -P) || continue',
    '  if [ "$r" = "$CUR" ] || [ "$r" = "$PREV" ]; then continue; fi',
    '  if printf \'%s\\n\' "$LINKS" | grep -Fxq "$r"; then echo "BUILD_KEPT=$r"; continue; fi',
    '  $LP rm -rf "$d" && echo "BUILD_PRUNED=$r"',
    'done',
  ]
}
