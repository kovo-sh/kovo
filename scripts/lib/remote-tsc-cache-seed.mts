/**
 * remote-tsc-cache-seed: per-base-SHA incremental-tsc seed cache for remote JOB worktrees (kovo-worker-1..4).
 *
 * Remote job worktrees (`kovo-remote-<id>/wt`) start without `.kovo/tsc.tsbuildinfo`, so the first
 * `npx tsc --noEmit --incremental --tsBuildInfoFile .kovo/tsc.tsbuildinfo` of every job is cold. This module builds
 * single-line POSIX sh commands, run on the remote node, that keep one seed per `origin/main` base SHA in
 * `<cacheRoot>/tsc-seed/<sha12>.tsbuildinfo` and install it into each new job worktree.
 *
 * Every buildinfo byte goes through scripts/lib/tsc-seed.mts (the ONE seed publisher/installer): a buildinfo's
 * `fileNames` are relative to the dir tsc wrote it in and its node_modules entries are realpaths, so a raw byte copy
 * into another worktree is not exact. `install` re-anchors every entry via the `.origin.json` sidecar and rejects a
 * TypeScript-version mismatch; `publish` writes buildinfo + sidecar + `.sha` stamp atomically (tmp + rename).
 *
 * Concurrency: seed, publish and prune run under one `flock` on `<cacheRoot>/tsc-seed/.lock`, so a publish never
 * races another publish of the same SHA (first publisher wins; later ones report `present`) and a prune never removes
 * a seed mid-install. Disk: after every seed/publish only the newest REMOTE_TSC_SEED_KEEP seeds (by mtime) survive.
 *
 * Outcomes (stdout, one line, exit 0): `remote-tsc-seed: installed=<seed>` | `kept-local` | `miss` | `rejected`
 * (tsc-seed prints the reason on stderr) and `remote-tsc-seed: published=<seed>` | `present` | `no_buildinfo` |
 * `publish_failed`. A seed miss/rejection is a colder typecheck, never a failed job; a non-zero exit means the cache dir
 * or lock itself is unusable.
 *
 * Preconditions on the remote: `<worktree>/node_modules` is linked (tsc-seed install needs its `typescript` version)
 * and `<worktree>/scripts/lib/tsc-seed.mts` exists (job worktrees are checkouts of this repo).
 */

// Disk bound only (each seed is a full-program buildinfo, ~1.5 MB): the newest seeds are kept, older ones pruned.
// kovo-cap: physical:REMOTE_TSC_SHA_SEEDS_PER_NODE
export const REMOTE_TSC_SEED_KEEP = 5
/** Cache subdirectory under the tsc cache root (sibling of worker-gate's `gate-tsc-trees`). */
const SEED_SUBDIR = 'tsc-seed'
const SHA_KEY_LEN = 12
const FULL_SHA_RE = /^[0-9a-f]{40,64}$/
/** Pruned names: exactly the keys this module writes (`<sha12>.tsbuildinfo`). */
const SEED_NAME_ERE = `^[0-9a-f]{${SHA_KEY_LEN}}\\.tsbuildinfo$`
/** Remote-evaluated default cache root: the same root as worker-gate / wt-new tsc seeds. */
const REMOTE_DEFAULT_ROOT_SH = '"${KOVO_TSC_CACHE_DIR:-$HOME/.cache/kovo}"'

/** Where the remote seed cache lives: an explicit absolute root, or the remote node's own tsc cache root. */
export type RemoteTscCacheRoot = { kind: 'remote_default' } | { kind: 'absolute'; path: string }

function assertNever(x: never): never {
  throw new Error(`remote-tsc-cache-seed: unhandled cache root ${JSON.stringify(x)}`)
}

/** POSIX single-quote `s` for sh; absolute, newline-free paths only (single-line command contract). */
function shQuotePath(label: string, s: string): string {
  if (!s.startsWith('/')) throw new Error(`remote-tsc-cache-seed: ${label} must be absolute: ${s}`)
  if (/[\n\r\0]/.test(s))
    throw new Error(`remote-tsc-cache-seed: ${label} contains a line break or NUL`)
  return `'${s.replaceAll("'", `'\\''`)}'`
}

function shaKey(baseSha: string): string {
  if (!FULL_SHA_RE.test(baseSha))
    throw new Error(`remote-tsc-cache-seed: baseSha must be a full lowercase commit id: ${baseSha}`)
  return baseSha.slice(0, SHA_KEY_LEN)
}

/** Deterministic seed file for `baseSha` under absolute tsc cache root `cacheDir`. */
export function remoteTscCachePath({
  cacheDir,
  baseSha,
}: {
  cacheDir: string
  baseSha: string
}): string {
  shQuotePath('cacheDir', cacheDir)
  return `${cacheDir.replace(/\/+$/, '')}/${SEED_SUBDIR}/${shaKey(baseSha)}.tsbuildinfo`
}

/** Shell prelude binding C (seed dir), W (worktree), F (seed file), T (tsc-seed CLI); creates C. */
function prelude(cacheRoot: RemoteTscCacheRoot, worktree: string, baseSha: string): string {
  let root: string
  switch (cacheRoot.kind) {
    case 'remote_default':
      root = REMOTE_DEFAULT_ROOT_SH
      break
    case 'absolute':
      root = shQuotePath('cacheRoot', cacheRoot.path.replace(/\/+$/, '') || '/')
      break
    default:
      return assertNever(cacheRoot)
  }
  return [
    `C=${root}/${SEED_SUBDIR}`,
    `W=${shQuotePath('remoteWorktreeDir', worktree)}`,
    `F="$C/${shaKey(baseSha)}.tsbuildinfo"`,
    'T="$W/scripts/lib/tsc-seed.mts"',
    'mkdir -p "$C"',
  ].join('; ')
}

/** Inside the lock: drop every seed (and its sidecars) beyond the newest REMOTE_TSC_SEED_KEEP by mtime. */
const PRUNE_SH =
  `( cd "$C" && ls -t | grep -E '${SEED_NAME_ERE}' | tail -n +${REMOTE_TSC_SEED_KEEP + 1} ` +
  '| while read -r P; do rm -f -- "$P" "$P.origin.json" "$P.sha"; done )'

/** Run `body` then prune, holding the exclusive cache lock (fd 9). */
const locked = (body: string): string => `( flock 9 || exit 1; ${body}; ${PRUNE_SH} ) 9>"$C/.lock"`

/**
 * Seed `<remoteWorktreeDir>/.kovo/tsc.tsbuildinfo` from the cached seed of `baseSha` (re-anchored by tsc-seed
 * install), then prune the cache to the newest REMOTE_TSC_SEED_KEEP seeds.
 */
export function buildRemoteTscSeedCmd({
  remoteWorktreeDir,
  cacheRoot,
  baseSha,
}: {
  remoteWorktreeDir: string
  cacheRoot: RemoteTscCacheRoot
  baseSha: string
}): string {
  const install =
    'if [ -s "$F" ] && [ -s "$F.origin.json" ]; then mkdir -p "$W/.kovo" && ' +
    'if R=$(node "$T" install --root "$W" --local "$W/.kovo/tsc.tsbuildinfo" --keep-newer-local "$F"); ' +
    'then echo "remote-tsc-seed: $R"; else echo "remote-tsc-seed: rejected"; fi; ' +
    'else echo "remote-tsc-seed: miss"; fi'
  return `${prelude(cacheRoot, remoteWorktreeDir, baseSha)} && ${locked(install)}`
}

/**
 * Publish `<remoteWorktreeDir>/.kovo/tsc.tsbuildinfo` as the cached seed of `baseSha` when no seed exists yet
 * (tsc-seed publish: atomic tmp + rename, `.origin.json` sidecar, `.sha` stamp), then prune the cache.
 */
export function buildRemoteTscPublishCmd({
  remoteWorktreeDir,
  cacheRoot,
  baseSha,
}: {
  remoteWorktreeDir: string
  cacheRoot: RemoteTscCacheRoot
  baseSha: string
}): string {
  const pre = prelude(cacheRoot, remoteWorktreeDir, baseSha) // validates baseSha (hex) before interpolation
  const publish =
    'if [ -s "$F" ] && [ -s "$F.origin.json" ]; then echo "remote-tsc-seed: present"; ' +
    'elif [ ! -s "$W/.kovo/tsc.tsbuildinfo" ]; then echo "remote-tsc-seed: no_buildinfo"; ' +
    `elif node "$T" publish --root "$W" --from "$W/.kovo/tsc.tsbuildinfo" --to "$F" --sha '${baseSha}'; ` +
    'then echo "remote-tsc-seed: published=$F"; else echo "remote-tsc-seed: publish_failed"; fi'
  return `${pre} && ${locked(publish)}`
}
