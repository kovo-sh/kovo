/**
 * remote-tsc-seed: warm incremental-tsc seeds for remote gate AND job worktrees (scripts/pool-scheduler.mjs
 * runRemoteGate / runRemoteJob; a job also installs the shipped main seed into its worktree: remoteJobSeedLines).
 *
 * Remote gate worktrees are `--detach`ed, so the remote host's `main.tsbuildinfo` never advances. Before a remote
 * gate, the local host seeds (`main.tsbuildinfo` + `strict.tsbuildinfo`, same resolution as worker-gate.sh /
 * gate-strict-scope.sh) are staged
 * and shipped (each WITH its `.origin.json` sidecar) next to the remote worktree as ONE tar over ONE scp handshake
 * (unpacked by the gate script itself, so no extra ssh round trip); the gate script points
 * `KOVO_GATE_TSC_CACHE` / `KOVO_STRICT_CACHE_FILE` at them, so worker-gate (incremental-tsc.mts bootstrap,
 * gate-strict-scope.sh) re-anchors them via scripts/lib/tsc-seed.mts install and the stale remote caches never win.
 *
 * After a green gate whose typecheck PASS stamp (`$WT/.kovo/tsc.tsbuildinfo.sha`) equals the gated SHA, the remote
 * buildinfo plus a POSIX-sh `.paths` file (realpaths of the remote `.kovo`, checkout, node_modules, worker/node_modules)
 * is pulled back and promoted to the local main seed, and the strict lane's `.kovo/tsc-strict.tsbuildinfo` (same `.kovo`
 * dir, same `.paths`) to the local strict seed (tsc-seed promoteHostSeed), so the strict seed advances with every
 * remote gate instead of only with local ones. Best-effort for the gate (a missing /
 * corrupt seed = a colder typecheck, never a failed gate); every skip is a reason string.
 *
 * Exactness stamp: the main seed ships with `<seed>.sha` = `<commit>\nlock=<hash>\n` (stampText), where `<hash>` is
 * seedLockHash of the node_modules that typechecked it (the pulled-back `.paths` `lock=` line, else the origin's
 * node_modules on this host).
 */

import { createHash } from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import {
  ORIGIN_SUFFIX,
  hostTscSeedFiles,
  parseOriginPathLines,
  promoteHostSeed,
  readSeedPair,
  type SeedPromotion,
  type SeedSlot as HostSeedSlot,
} from './tsc-seed.mts'

type Env = Record<string, string | undefined>
type SeedSlot = { slot: 'main' | 'strict'; stagedName: string; gateEnv: string }
type StagedSeed = SeedSlot & { path: string; stamped: boolean }
type SkippedSeed = { slot: SeedSlot['slot']; file: string; reason: string }
type ExecResult = { code: number | null }
type Exec = (cmd: string, args: string[], opts: { env: Env }) => Promise<ExecResult>
/** The caller's scp transport (pool-scheduler runRemoteGate: execFile port + batch-mode scp binary). */
type SeedIoFields = Record<'host' | 'remoteTmp' | 'localTmp' | 'connectSec' | 'scpBin', string>
export type SeedIo = SeedIoFields & { execCmd: Exec; env: Env }

/** Seed slots: local cache file -> staged/remote file name -> gate env var that points worker-gate at it. */
const slot = (name: SeedSlot['slot'], stagedName: string, gateEnv: string): SeedSlot =>
  Object.freeze({ slot: name, stagedName, gateEnv })
export const TSC_SEED_SLOTS = Object.freeze([
  slot('main', 'seed-tsc.tsbuildinfo', 'KOVO_GATE_TSC_CACHE'),
  slot('strict', 'seed-strict.tsbuildinfo', 'KOVO_STRICT_CACHE_FILE'),
])
/** The single tar (staged seeds + sidecars) shipped into the gate temp dir; unpacked by remoteSeedExportLines. */
const SEED_TAR_NAME = 'tsc-seeds.tar'
/** Remote file (inside the gate's 0700 temp dir) holding the green gate's buildinfo for the pull-back. */
export const REMOTE_TSC_OUT_NAME = 'out-tsc.tsbuildinfo'
/** Remote file holding the green gate's strict-lane buildinfo (absent when the strict lane left none). */
export const REMOTE_TSC_STRICT_OUT_NAME = 'out-tsc-strict.tsbuildinfo'
/** stderr marker the remote gate prints when REMOTE_TSC_OUT_NAME is ready (and its temp dir was kept). */
export const REMOTE_TSC_OUT_MARKER = '__KOVO_REMOTE_TSC_OUT__='
/** Suffix of the pulled-back realpath file (`key=value` lines, see remoteSeedPullBackLines). */
const PATHS_SUFFIX = '.paths'
/** Commit stamp beside a seed (tsc-seed publishRaw; line 1 = commit, optional `lock=` line). */
const STAMP_SUFFIX = '.sha'
const HIDDEN_LOCKFILE = '.package-lock.json'
const SHA_RE = /^[0-9a-f]{40,64}$/

const readOrNull = (file: string): Buffer | null => {
  try {
    return readFileSync(file)
  } catch {
    return null
  }
}

/**
 * sha256 over the installed hidden lockfiles (`<nm>/.package-lock.json`, then `<wnm>/.package-lock.json` when
 * present). null when node_modules has none.
 */
function seedLockHash(nmDir: string | null, wnmDir: string | null): string | null {
  const nm = nmDir === null ? null : readOrNull(join(nmDir, HIDDEN_LOCKFILE))
  if (nm === null) return null
  const wnm = wnmDir === null ? null : readOrNull(join(wnmDir, HIDDEN_LOCKFILE))
  return createHash('sha256')
    .update(nm)
    .update(wnm ?? Buffer.alloc(0))
    .digest('hex')
}

/** `key=value` line lookup (the `.sha` stamp / `.paths` formats). */
const lineValue = (text: string, key: string): string | null => {
  const line = text.split('\n').find(l => l.startsWith(`${key}=`))
  return line === undefined ? null : line.slice(key.length + 1)
}

/** Stamp text: commit line + `lock=` line (empty = unknown node_modules, never ranked exact). */
const stampText = (sha: string, lock: string | null): string => `${sha}\nlock=${lock ?? ''}\n`

/**
 * The exactness stamp for host seed `file` (origin JSON `origin`): null when it has no commit stamp. A recorded
 * `lock=` line wins (pull-back); otherwise the origin's node_modules on this host are hashed.
 */
function seedStamp(file: string, origin: string): string | null {
  const text = readOrNull(`${file}${STAMP_SUFFIX}`)?.toString('utf8') ?? ''
  const sha = text.split('\n')[0]?.trim() ?? ''
  if (!SHA_RE.test(sha)) return null
  const recorded = lineValue(text, 'lock')
  if (recorded !== null) return stampText(sha, SHA_RE.test(recorded) ? recorded : null)
  const o = JSON.parse(origin) as { nmReal: string | null; wnmReal: string | null }
  return stampText(sha, seedLockHash(o.nmReal, o.wnmReal))
}

/** Validate the host seed pairs (buildinfo + `.origin.json`) and copy the usable ones into `stageDir`. */
export function stageTscSeeds(
  stageDir: string,
  env: Env = process.env,
): { staged: StagedSeed[]; skipped: SkippedSeed[] } {
  const files = hostTscSeedFiles(env)
  const staged: StagedSeed[] = []
  const skipped: SkippedSeed[] = []
  for (const { slot, stagedName, gateEnv } of TSC_SEED_SLOTS) {
    const file = files[slot]
    const pair = readSeedPair(file)
    if (!pair.ok) {
      skipped.push({ slot, file, reason: pair.reason })
      continue
    }
    const path = join(stageDir, stagedName)
    const stamp = slot === 'main' ? seedStamp(file, pair.value.origin) : null
    try {
      writeFileSync(path, pair.value.raw, { mode: 0o600 })
      writeFileSync(`${path}${ORIGIN_SUFFIX}`, pair.value.origin, { mode: 0o600 })
      if (stamp !== null) writeFileSync(`${path}${STAMP_SUFFIX}`, stamp, { mode: 0o600 })
      staged.push({ slot, path, stagedName, gateEnv, stamped: stamp !== null })
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code ?? 'error'
      skipped.push({ slot, file, reason: `stage_failed:${code}` })
    }
  }
  return { staged, skipped }
}

/**
 * POSIX sh lines for the remote gate script (after `cd "$WT"`): export each shipped seed's gate env var when the
 * file arrived. `stagedNames` = the staged seeds that were shipped into "$REMOTE_TMP".
 */
export function remoteSeedExportLines(stagedNames: readonly string[]): string[] {
  const slots = TSC_SEED_SLOTS.filter(s => stagedNames.includes(s.stagedName))
  if (slots.length === 0) return []
  const tar = `"$REMOTE_TMP/${SEED_TAR_NAME}"`
  return [
    // A failed unpack drops every seed (never a partial one): a colder typecheck, never a failed gate.
    `if ! tar -xf ${tar} -C "$REMOTE_TMP" 2>/dev/null; then`,
    '  echo "[remote-gate] tsc seed unpack failed; typechecking cold" >&2; rm -f "$REMOTE_TMP"/seed-*',
    'fi',
    `rm -f ${tar}`,
    ...slots.map(
      s =>
        `if [ -s "$REMOTE_TMP/${s.stagedName}" ] && [ -s "$REMOTE_TMP/${s.stagedName}${ORIGIN_SUFFIX}" ]; ` +
        `then export ${s.gateEnv}="$REMOTE_TMP/${s.stagedName}"; fi`,
    ),
  ]
}

/** Buildinfo every job worktree's own incremental tsc reads (worker-self-check.sh, wt-new.sh --seed-only). */
const JOB_LOCAL_BUILDINFO = '.kovo/tsc.tsbuildinfo'

/**
 * POSIX sh lines for the remote JOB script (scripts/pool-scheduler.mjs buildRemoteJobScript, after the worktree's
 * node_modules are linked): unpack + export the shipped seeds exactly as a gate does, then install the main seed into
 * "$WT/.kovo/tsc.tsbuildinfo" through the tsc-seed CLI (`.origin.json` re-anchoring + TS version check), so the
 * worker's first `tsc --incremental` is warm. Fail-open: a rejected / missing seed is a cold typecheck, never a
 * failed job, and the reason is printed on stderr.
 */
export function remoteJobSeedLines(stagedNames: readonly string[]): string[] {
  const exports = remoteSeedExportLines(stagedNames)
  const main = TSC_SEED_SLOTS.find(s => s.slot === 'main')
  if (main === undefined || !stagedNames.includes(main.stagedName)) return exports
  const seed = `"$${main.gateEnv}"`
  const install = `node "$WT/scripts/lib/tsc-seed.mts" install --root "$WT" --local "$WT/${JOB_LOCAL_BUILDINFO}" ${seed}`
  return [
    ...exports,
    `if [ -n "\${${main.gateEnv}:-}" ]; then`,
    `  if ! { mkdir -p "$WT/.kovo" && ${install} >&2; }; then`,
    '    echo "[remote-job] tsc seed install failed; worker typechecks cold" >&2',
    '  fi',
    'fi',
  ]
}

/**
 * POSIX sh lines that run after a green gate: when the typecheck PASS stamp names the gated "$SHA", keep the temp dir
 * (KEEP_TMP=1), copy the buildinfo out of the worktree with a `.paths` file of the realpaths its `fileNames` are
 * relative to (tsc-seed OriginPaths), and announce it on stderr for the pull-back.
 */
export function remoteSeedPullBackLines(): string[] {
  const out = `"$REMOTE_TMP/${REMOTE_TSC_OUT_NAME}"`
  return [
    'TSC_STAMP=$(head -n1 "$WT/.kovo/tsc.tsbuildinfo.sha" 2>/dev/null | tr -d \'[:space:]\' || true)',
    'if [ "$TSC_STAMP" = "$SHA" ] && [ -s "$WT/.kovo/tsc.tsbuildinfo" ]; then',
    `  if cp "$WT/.kovo/tsc.tsbuildinfo" ${out} && {`,
    '    printf \'dir=%s\\n\' "$(cd "$WT/.kovo" && pwd -P)"; printf \'rootReal=%s\\n\' "$(cd "$WT" && pwd -P)"',
    '    printf \'nmReal=%s\\n\' "$(cd "$WT/node_modules" 2>/dev/null && pwd -P)"',
    '    printf \'wnmReal=%s\\n\' "$(cd "$WT/worker/node_modules" 2>/dev/null && pwd -P)"',
    // seedLockHash of the node_modules that typechecked this buildinfo (empty = unknown).
    `    NM_LOCK="$WT/node_modules/${HIDDEN_LOCKFILE}"; WNM_LOCK="$WT/worker/node_modules/${HIDDEN_LOCKFILE}"`,
    '    if [ -r "$NM_LOCK" ]; then if [ -r "$WNM_LOCK" ]; then cat "$NM_LOCK" "$WNM_LOCK"; else cat "$NM_LOCK"; fi \\',
    "      | sha256sum | sed 's/ .*//;s/^/lock=/'; else echo lock=; fi",
    `  } > "$REMOTE_TMP/${REMOTE_TSC_OUT_NAME}${PATHS_SUFFIX}"; then`,
    '    KEEP_TMP=1',
    // The strict lane's buildinfo shares the `.kovo` dir (and so the `.paths`); absent = no strict refresh.
    '    STRICT_BI="$WT/.kovo/tsc-strict.tsbuildinfo"',
    `    if [ -s "$STRICT_BI" ]; then cp "$STRICT_BI" "$REMOTE_TMP/${REMOTE_TSC_STRICT_OUT_NAME}" || true; fi`,
    `    printf '\\n%s%s\\n' '${REMOTE_TSC_OUT_MARKER}' "$SHA" >&2`,
    '  fi',
    'fi',
  ]
}

/**
 * Promote a pulled-back remote buildinfo (`pulledFile` + the `.paths` realpaths `pathsFile`) to the local `slot` seed;
 * the main seed gets the `.sha` stamp of `tipSha` + the `lock=` line (tsc-seed promoteHostSeed: main base only,
 * degenerate buildinfo never promoted).
 */
export function promotePulledTscSeed(
  slot: HostSeedSlot,
  pulledFile: string,
  pathsFile: string,
  tipSha: string,
  baseRef: string,
  env: Env = process.env,
): SeedPromotion {
  const file = hostTscSeedFiles(env)[slot]
  let raw: string
  let pathsText: string
  try {
    raw = readFileSync(pulledFile, 'utf8')
    pathsText = readFileSync(pathsFile, 'utf8')
  } catch (err) {
    return {
      promoted: false,
      reason: `pulled_unreadable:${(err as NodeJS.ErrnoException)?.code ?? 'error'}`,
      file,
    }
  }
  const paths = parseOriginPathLines(pathsText)
  if (!paths.ok) return { promoted: false, reason: paths.reason, file }
  const promoted = promoteHostSeed(slot, { raw, paths: paths.value }, tipSha, baseRef, env)
  if (!promoted.promoted || slot !== 'main') return promoted // only the main seed carries the exactness stamp
  const lock = lineValue(pathsText, 'lock') ?? ''
  try {
    writeFileSync(`${file}${STAMP_SUFFIX}`, stampText(tipSha, SHA_RE.test(lock) ? lock : null))
  } catch (err) {
    return {
      ...promoted,
      reason: `stamp_lock_failed:${(err as NodeJS.ErrnoException)?.code ?? 'error'}`,
    }
  }
  return promoted
}

/** One batch-mode scp through the caller's exec port: { host, connectSec, scpBin, execCmd, env } + src/dst. */
function scp(io: SeedIo, src: string, dst: string): Promise<ExecResult> {
  const opts = ['-q', '-o', `ConnectTimeout=${io.connectSec}`, '-o', 'BatchMode=yes', '--']
  return io.execCmd(io.scpBin, [...opts, src, dst], { env: io.env })
}

/**
 * Stage the usable host seed pairs (buildinfo + `.origin.json` + the main `.sha` stamp) and ship them into the remote
 * gate temp dir as ONE tar over ONE scp (was one scp per file). All-or-nothing: a failed pack / copy ships no seed.
 * `notes` = per-seed skip / failure reasons for the log.
 */
export async function shipTscSeeds(io: SeedIo): Promise<{ shipped: string[]; notes: string[] }> {
  const { staged, skipped } = stageTscSeeds(io.localTmp, io.env)
  const notes = skipped.map(s => `${s.slot}:${s.reason}`)
  // An unstamped main seed still ships, unranked (unknown exactness).
  for (const s of staged) if (s.slot === 'main' && !s.stamped) notes.push(`${s.slot}:unstamped`)
  if (staged.length === 0) return { shipped: [], notes }
  const members = staged.flatMap(s => [
    s.stagedName,
    `${s.stagedName}${ORIGIN_SUFFIX}`,
    ...(s.stamped ? [`${s.stagedName}${STAMP_SUFFIX}`] : []),
  ])
  const tar = join(io.localTmp, SEED_TAR_NAME)
  const packed = await io.execCmd('tar', ['-C', io.localTmp, '-cf', tar, ...members], {
    env: io.env,
  })
  const res =
    packed.code === 0 ? await scp(io, tar, `${io.host}:${io.remoteTmp}/${SEED_TAR_NAME}`) : null
  if (res?.code === 0) return { shipped: staged.map(s => s.stagedName), notes }
  const why = res === null ? `tar_exit_${packed.code}` : 'scp_failed'
  return { shipped: [], notes: [...notes, ...staged.map(s => `${s.slot}:${why}`)] }
}

/**
 * scp the green gate's buildinfo + `.paths` back from the remote temp dir and promote it to the main seed, then the
 * strict-lane buildinfo (when the gate left one) to the strict seed. One outcome per slot.
 */
export async function pullBackTscSeed(
  io: SeedIo,
  sha: string,
  baseRef: string,
): Promise<Record<HostSeedSlot, SeedPromotion>> {
  const files = hostTscSeedFiles(io.env)
  const pulled = join(io.localTmp, REMOTE_TSC_OUT_NAME)
  const paths = `${pulled}${PATHS_SUFFIX}`
  const remote = (name: string) => `${io.host}:${io.remoteTmp}/${name}`
  const failed = (slot: HostSeedSlot, reason: string): SeedPromotion => ({
    promoted: false,
    reason,
    file: files[slot],
  })
  for (const [from, to] of [
    [remote(REMOTE_TSC_OUT_NAME), pulled],
    [remote(`${REMOTE_TSC_OUT_NAME}${PATHS_SUFFIX}`), paths],
  ] as const) {
    if ((await scp(io, from, to)).code !== 0)
      return {
        main: failed('main', 'pull_back_scp_failed'),
        strict: failed('strict', 'pull_back_scp_failed'),
      }
  }
  const main = promotePulledTscSeed('main', pulled, paths, sha, baseRef, io.env)
  const strictPulled = join(io.localTmp, REMOTE_TSC_STRICT_OUT_NAME)
  // A missing remote strict buildinfo (the strict lane left none) is no refresh, never a failure.
  const strictCopied = (await scp(io, remote(REMOTE_TSC_STRICT_OUT_NAME), strictPulled)).code === 0
  const strict = strictCopied
    ? promotePulledTscSeed('strict', strictPulled, paths, sha, baseRef, io.env)
    : failed('strict', 'no_buildinfo')
  return { main, strict }
}
