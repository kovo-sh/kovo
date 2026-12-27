/**
 * Off-loop merge landers (QA bug hunt a51aed10e). Every merge child the dispatcher waits on runs through ONE async
 * collector, `spawnCollect`, so the dispatcher's event loop (pool-lease heartbeats, lease renewals, other jobs'
 * events, SIGTERM) keeps running for the whole gate. The finished child is handed to the same parsers the sync
 * path uses (`mergeStreamOutcome`, `parseMergeBatchResult`), so verdict and exit mapping cannot drift.
 */

import { type ChildProcess, spawn as nodeSpawn } from 'node:child_process'
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'

type Env = Record<string, string | undefined>
type Say = (line: string) => void
/** The spawnSync-shaped result every merge-output parser reads. */
export type CollectedRun = {
  status: number | null
  signal: NodeJS.Signals | null
  error: Error | undefined
  stdout: string
  stderr: string
}
type SpawnOpts = { cwd: string; env: Env; encoding: 'utf8'; maxBuffer: number }
type MergeRow = {
  exit: number
  line: string
  status?: string
  summary?: string
  [k: string]: unknown
}
/** Lease token of a currently-owned `withMergeLock` acquisition (opaque here). */
type Lease = { lockDir: string | null; pid: number; nonce: string | null }

type ResultsLib = {
  MERGE_BATCH_SCRIPT: string
  buildMergeBatchCommand(branches: string[]): string[]
  mergeStreamSpawnArgs(
    branch: string,
    o: { repoRoot: string; env: Env; say: Say },
  ): [string, string[], SpawnOpts]
  mergeStreamOutcome(branch: string, r: CollectedRun, o: { env: Env; say: Say }): MergeRow
  parseMergeBatchResult(r: CollectedRun, branches: string[]): Record<string, MergeRow>
  withSavedFindings(
    out: Record<string, MergeRow>,
    o: { env: Env; say: Say },
  ): Record<string, MergeRow>
}
type MergeLockLib = {
  mergeLockTokenEnv(lease: Lease): Env
  withMergeLock<T>(lockDir: string, fn: (lease: Lease) => Promise<T>, deps: object): Promise<T>
}
// The .mjs siblings ship no typings (no allowJs): typed dynamic imports, dereferenced only at call time.
const lib = (rel: string) => import(new URL(rel, import.meta.url).href)
const resultsLib = async () => (await lib('./kovo-dispatch-results.mjs')) as ResultsLib
const mergeLockLib = async () => (await lib('./kovo-dispatch-merge-lock.mjs')) as MergeLockLib

/**
 * Async `spawnSync` twin: resolves the same `{ status, signal, error, stdout, stderr }` shape (utf8) once the child
 * closes. `maxBuffer` is the physical stdout+stderr ceiling (bytes): past it the child is SIGTERMed and `error`
 * carries `code: 'ENOBUFS'`, exactly like spawnSync. `onChild` sees the child synchronously (abort registration).
 */
export function spawnCollect(
  file: string,
  args: string[],
  o: {
    cwd?: string
    env: Env
    maxBuffer: number
    detached?: boolean
    onChild?: (c: ChildProcess) => void
  },
): Promise<CollectedRun> {
  const { cwd, env, maxBuffer, detached = false, onChild = () => {} } = o
  return new Promise(resolveRun => {
    const child = nodeSpawn(file, args, { cwd, env, detached, stdio: ['ignore', 'pipe', 'pipe'] })
    onChild(child)
    const chunks: { stdout: Buffer[]; stderr: Buffer[] } = { stdout: [], stderr: [] }
    let bytes = 0
    let overflow: (Error & { code: string }) | undefined
    const collect = (stream: 'stdout' | 'stderr') => (c: Buffer) => {
      if (overflow) return
      bytes += c.length
      if (bytes > maxBuffer) {
        const msg = `spawnCollect ${file} ENOBUFS: output > ${maxBuffer} bytes`
        overflow = Object.assign(new Error(msg), { code: 'ENOBUFS' })
        child.kill('SIGTERM')
        return
      }
      chunks[stream].push(c)
    }
    child.stdout.on('data', collect('stdout'))
    child.stderr.on('data', collect('stderr'))
    let settled = false
    const settle = (
      status: number | null,
      signal: NodeJS.Signals | null,
      error: Error | undefined,
    ) => {
      if (settled) return
      settled = true
      const text = (s: 'stdout' | 'stderr') => Buffer.concat(chunks[s]).toString('utf8')
      resolveRun({ status, signal, error, stdout: text('stdout'), stderr: text('stderr') })
    }
    child.on('error', e => settle(null, null, e))
    child.on('close', (code, signal) => settle(overflow ? null : code, signal, overflow))
  })
}

export type RepairMergeDeps = {
  repoRoot: string
  lockDir: string
  env?: Env
  /** Merge-child runner (tests inject a fake); a sync return value is awaited the same way. */
  spawn?: (file: string, args: string[], o: SpawnOpts) => CollectedRun | Promise<CollectedRun>
  exists?: (path: string) => boolean
  say?: Say
  lockDeps?: object
  requireBatch?: boolean
}

/**
 * Land one `--auto-repair`ed branch. Default: merge-stream.sh WITHOUT the outer lock (it pre-gates
 * speculatively and locks only to land, BH7-06). `requireBatch` (opus-review repairs) lands through
 * merge-batch.mjs under the repo-wide merge lock so the repaired tip re-runs the 8-Rule Opus seam gate,
 * and fails closed when merge-batch.mjs is missing; merge-batch inherits the lock only through this acquisition's
 * explicit lease token (never by being a descendant of the dispatcher). Both children run async (`spawn`, default
 * `spawnCollect`): the dispatcher's run loop never blocks on the gate. Returns `{ exit, line, status?, summary? }`.
 */
export async function runRepairMerge(branch: string, deps: RepairMergeDeps): Promise<MergeRow> {
  const { repoRoot, lockDir, env = process.env, spawn = spawnCollect, exists = existsSync } = deps
  const { say = () => {}, lockDeps, requireBatch = false } = deps
  const results = await resultsLib()
  const run = (cmd: string, args: string[], o: SpawnOpts) =>
    spawn(cmd === 'node' ? process.execPath : cmd, args, o)
  if (!requireBatch) {
    const [file, args, opts] = results.mergeStreamSpawnArgs(branch, { repoRoot, env, say })
    return results.mergeStreamOutcome(branch, await run(file, args, opts), { env, say })
  }
  const script = results.MERGE_BATCH_SCRIPT
  if (!exists(join(repoRoot, script))) {
    // The 8-Rule Opus seam gate lives only in merge-batch.mjs: never fall back to merge-stream.sh here.
    const line = `merge-batch: UNAVAILABLE ${script} missing (seam review required)`
    say(`[kovo-dispatch] MERGE_BATCH_REQUIRED_UNAVAILABLE ${script} missing in ${repoRoot}`)
    return { exit: 1, line, summary: line }
  }
  const { mergeLockTokenEnv, withMergeLock } = await mergeLockLib()
  const onWait = () => say(`[kovo-dispatch] MERGE_WAIT batch=1 lock=${lockDir}`)
  return withMergeLock(
    lockDir,
    async lease => {
      const cmd = results.buildMergeBatchCommand([branch])
      say(`[kovo-dispatch] MERGE_BATCH_START branches=1 cmd=${cmd.join(' ')}`)
      const r = await run(cmd[0], cmd.slice(1), {
        cwd: repoRoot,
        env: ensureKovoTmpEnv({ ...env, ...mergeLockTokenEnv(lease) }),
        encoding: 'utf8',
        maxBuffer: 64 << 20,
      })
      const parsed = results.parseMergeBatchResult(r, [branch])
      const out = results.withSavedFindings(parsed, { env, say })[branch]
      say(
        `[kovo-dispatch] MERGE_BATCH_DONE exit=${r.status ?? 'signal'} landed=${out.exit === 0 ? 1 : 0}/1`,
      )
      return out
    },
    { ...lockDeps, onWait },
  )
}
