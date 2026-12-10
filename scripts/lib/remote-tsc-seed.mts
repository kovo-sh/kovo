/**
 * remote-tsc-seed: warm incremental-tsc seeds for remote gate worktrees (scripts/pool-scheduler.mjs runRemoteGate).
 *
 * Remote gate worktrees are `--detach`ed, so the remote host's `main.tsbuildinfo` never advances, and its shared
 * `gate-tsc.tsbuildinfo` is clobbered by unrelated branches. Before a remote gate, the local host seeds
 * (`main.tsbuildinfo` + `strict.tsbuildinfo`, same resolution as worker-gate.sh / gate-strict-scope.sh) are staged
 * and shipped next to the remote worktree; the gate script points `KOVO_GATE_TSC_CACHE` / `KOVO_STRICT_CACHE_FILE`
 * at them, so worker-gate's own seed chain rebases them into `$WT/.kovo/` and the stale remote caches never win.
 *
 * After a green gate whose typecheck PASS stamp (`$WT/.kovo/tsc.tsbuildinfo.sha`) equals the gated SHA, the remote
 * buildinfo is pulled back and promoted to the local main seed (merge-batch promoteTscSeed contract). Best-effort for
 * the gate (a missing / corrupt seed = a colder typecheck, never a failed gate); every skip is a reason string.
 */

import { copyFileSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'

type Env = Record<string, string | undefined>
type SeedSlot = { slot: 'main' | 'strict'; stagedName: string; gateEnv: string }
type StagedSeed = SeedSlot & { path: string }
type SkippedSeed = { slot: SeedSlot['slot']; file: string; reason: string }
type ExecResult = { code: number | null }
type Exec = (cmd: string, args: string[], opts: { env: Env }) => Promise<ExecResult>
/** The caller's scp transport (pool-scheduler runRemoteGate: execFile port + batch-mode scp binary). */
type SeedIoFields = Record<'host' | 'remoteTmp' | 'localTmp' | 'connectSec' | 'scpBin', string>
export type SeedIo = SeedIoFields & { execCmd: Exec; env: Env }
export type SeedPromotion = { promoted: boolean; reason: string; file: string }

/** Seed slots: local cache file -> staged/remote file name -> gate env var that points worker-gate at it. */
const slot = (name: SeedSlot['slot'], stagedName: string, gateEnv: string): SeedSlot =>
  Object.freeze({ slot: name, stagedName, gateEnv })
export const TSC_SEED_SLOTS = Object.freeze([
  slot('main', 'seed-tsc.tsbuildinfo', 'KOVO_GATE_TSC_CACHE'),
  slot('strict', 'seed-strict.tsbuildinfo', 'KOVO_STRICT_CACHE_FILE'),
])
/** Remote file (inside the gate's 0700 temp dir) holding the green gate's buildinfo for the pull-back. */
export const REMOTE_TSC_OUT_NAME = 'out-tsc.tsbuildinfo'
/** stderr marker the remote gate prints when REMOTE_TSC_OUT_NAME is ready (and its temp dir was kept). */
export const REMOTE_TSC_OUT_MARKER = '__KOVO_REMOTE_TSC_OUT__='

/** Host seed files, resolved exactly like worker-gate.sh (main) and gate-strict-scope.sh (strict). */
export function localTscSeedFiles(env: Env = process.env): Record<SeedSlot['slot'], string> {
  const dir = env.KOVO_TSC_CACHE_DIR || join(homedir(), '.cache', 'kovo')
  return {
    main: env.KOVO_TSC_CACHE_FILE || join(dir, 'main.tsbuildinfo'),
    strict: env.KOVO_STRICT_CACHE_FILE || join(dir, 'strict.tsbuildinfo'),
  }
}

/**
 * Why `raw` is not a usable incremental buildinfo (null = usable): valid JSON with a TS `version` and a NON-EMPTY
 * `fileNames` (worker-gate.sh tsc_buildinfo_valid parity).
 */
export function buildinfoDefect(raw: string): string | null {
  let data: { version?: unknown; fileNames?: unknown } | null
  try {
    data = JSON.parse(raw)
  } catch {
    return 'invalid_json'
  }
  if (!data || typeof data !== 'object') return 'not_an_object'
  if (typeof data.version !== 'string' || data.version.length === 0) return 'missing_version'
  if (!Array.isArray(data.fileNames) || data.fileNames.length === 0) return 'empty_file_names'
  return null
}

type SeedRead = { raw: string; error?: undefined } | { raw?: undefined; error: string }
function readSeed(file: string): SeedRead {
  try {
    return { raw: readFileSync(file, 'utf8') }
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code
    return { error: code === 'ENOENT' ? 'missing' : `unreadable:${code ?? 'error'}` }
  }
}

/** Validate the host seeds and copy the usable ones into `stageDir` under their staged names. */
export function stageTscSeeds(
  stageDir: string,
  env: Env = process.env,
): { staged: StagedSeed[]; skipped: SkippedSeed[] } {
  const files = localTscSeedFiles(env)
  const staged: StagedSeed[] = []
  const skipped: SkippedSeed[] = []
  for (const { slot, stagedName, gateEnv } of TSC_SEED_SLOTS) {
    const file = files[slot]
    const read = readSeed(file)
    const reason = read.error ?? buildinfoDefect(read.raw ?? '')
    if (reason || read.raw === undefined) {
      skipped.push({ slot, file, reason: reason ?? 'missing' })
      continue
    }
    const path = join(stageDir, stagedName)
    try {
      writeFileSync(path, read.raw, { mode: 0o600 })
      staged.push({ slot, path, stagedName, gateEnv })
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
  return TSC_SEED_SLOTS.filter(s => stagedNames.includes(s.stagedName)).map(
    s =>
      `if [ -s "$REMOTE_TMP/${s.stagedName}" ]; then export ${s.gateEnv}="$REMOTE_TMP/${s.stagedName}"; fi`,
  )
}

/**
 * POSIX sh lines that run after a green gate: when the typecheck PASS stamp names the gated "$SHA", keep the temp dir
 * (KEEP_TMP=1), copy the buildinfo out of the worktree, and announce it on stderr for the pull-back.
 */
export function remoteSeedPullBackLines(): string[] {
  return [
    'TSC_STAMP=$(head -n1 "$WT/.kovo/tsc.tsbuildinfo.sha" 2>/dev/null | tr -d \'[:space:]\' || true)',
    'if [ "$TSC_STAMP" = "$SHA" ] && [ -s "$WT/.kovo/tsc.tsbuildinfo" ]; then',
    `  if cp "$WT/.kovo/tsc.tsbuildinfo" "$REMOTE_TMP/${REMOTE_TSC_OUT_NAME}"; then`,
    '    KEEP_TMP=1',
    `    printf '\\n%s%s\\n' '${REMOTE_TSC_OUT_MARKER}' "$SHA" >&2`,
    '  fi',
    'fi',
  ]
}

/** Promote a pulled-back remote buildinfo (`pulledFile`) to the local main seed with a `.sha` stamp of `tipSha`. */
export function promotePulledTscSeed(
  pulledFile: string,
  tipSha: string,
  baseRef: string,
  env: Env = process.env,
): SeedPromotion {
  const file = localTscSeedFiles(env).main
  if (baseRef !== 'main' && !env.KOVO_TSC_CACHE_FILE)
    return { promoted: false, reason: 'non_main_base', file }
  const read = readSeed(pulledFile)
  const defect = read.error ?? buildinfoDefect(read.raw ?? '')
  if (defect) return { promoted: false, reason: `degenerate_buildinfo:${defect}`, file }
  const tmp = `${file}.tmp.${process.pid}`
  try {
    mkdirSync(dirname(file), { recursive: true })
    copyFileSync(pulledFile, tmp)
    renameSync(tmp, file)
    writeFileSync(`${tmp}.sha`, `${tipSha}\n`)
    renameSync(`${tmp}.sha`, `${file}.sha`)
    return { promoted: true, reason: '', file }
  } catch (err) {
    rmSync(tmp, { force: true })
    rmSync(`${tmp}.sha`, { force: true })
    const e = err as NodeJS.ErrnoException
    const why = e?.code ?? e?.name ?? 'error'
    return { promoted: false, reason: `promotion_failed:${why}`, file }
  }
}

/** One batch-mode scp through the caller's exec port: { host, connectSec, scpBin, execCmd, env } + src/dst. */
function scp(io: SeedIo, src: string, dst: string): Promise<ExecResult> {
  const opts = ['-q', '-o', `ConnectTimeout=${io.connectSec}`, '-o', 'BatchMode=yes', '--']
  return io.execCmd(io.scpBin, [...opts, src, dst], { env: io.env })
}

/** Stage + scp the usable host seeds into the remote gate temp dir (one scp per seed; a failed copy drops only */
/** that seed). `notes` = per-seed skip / failure reasons for the log. */
export async function shipTscSeeds(io: SeedIo): Promise<{ shipped: string[]; notes: string[] }> {
  const { staged, skipped } = stageTscSeeds(io.localTmp, io.env)
  const notes = skipped.map(s => `${s.slot}:${s.reason}`)
  const shipped: string[] = []
  for (const s of staged) {
    const res = await scp(io, s.path, `${io.host}:${io.remoteTmp}/${s.stagedName}`)
    if (res.code === 0) shipped.push(s.stagedName)
    else notes.push(`${s.slot}:scp_failed`)
  }
  return { shipped, notes }
}

/** scp the green gate's buildinfo back from the remote temp dir and promote it (see promotePulledTscSeed). */
export async function pullBackTscSeed(
  io: SeedIo,
  sha: string,
  baseRef: string,
): Promise<SeedPromotion> {
  const pulled = join(io.localTmp, REMOTE_TSC_OUT_NAME)
  const res = await scp(io, `${io.host}:${io.remoteTmp}/${REMOTE_TSC_OUT_NAME}`, pulled)
  if (res.code !== 0) {
    return { promoted: false, reason: 'pull_back_scp_failed', file: localTscSeedFiles(io.env).main }
  }
  return promotePulledTscSeed(pulled, sha, baseRef, io.env)
}
