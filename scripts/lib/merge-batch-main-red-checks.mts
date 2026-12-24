/**
 * MAIN_RED for gate CHECKS (static / AST / ratchet phases), beside merge-batch-main-red.mts's test-file classifier:
 * a gate check that also fails on the batch base TODAY is main-wide red, never the batch's fault.
 *
 * The motivating class is a dated baseline / exception entry (an unwired-export exception's `expires`, an
 * auto-quarantine `expiresAt`, any ratchet entry with a deadline) whose expiry passed after the base landed green:
 * every batch on that base fails the same check. Rather than reading each expiry format (one reader per baseline:
 * a hand-kept list), the base re-runs exactly the failing checks through its OWN gate registry and runner, so any
 * time-dependent (or otherwise base-wide) check failure is attested the same way.
 *
 *   - failedGatePhases(): the FAIL phases of worker-gate's last `FAILED_PHASES=` record (merge-gate-phases.mts).
 *   - makeRerunChecksOnBase(): in a base checkout (a detached worktree here, or one merge-gate-class pool node when
 *     the registry parks `local`: merge-batch-base-rerun-place, worker saturation waits for a gate slot),
 *     `bash scripts/worker-gate.sh --print-static-checks --with-unwired` lists the base registry; the failing phases
 *     it declares (`static: <label>` or the bare label) re-run through `node scripts/run-static-checks.ts --specs
 *     <subset> --json` with `KOVO_GATE_BASE_REF=<base>`, wall-capped by the registered `remoteGateWallMs` budget.
 *     Only a completed run (sentinel, one result per listed check, exit 0 / 1 for each) is conclusive; anything else
 *     is `inconclusive` (base state unknown: never blame, never red).
 *   - createBaseCheckClassifier(): per-run memo (baseSha -> phase -> red / clean / absent) and the verdict:
 *     `none` (no failing phase is a base check), `branch` (>= 1 failing check passes on base), `red` (every one fails
 *     on base; `unmatched` lists failing phases the base registry does not declare), or `inconclusive`.
 */
import { spawn, spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { resolveMergeGateHangBudget } from '../../src/server/core/budgets/run-safety-budgets-merge-gate.ts'
import { ensureKovoTmpEnv, resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { linkWorktreeDeps } from './link-worktree-deps.mts'
import { spawnGit } from './merge-batch-base-rerun-io.mts'
import { gatePlacement, loadBaseRerunGate } from './merge-batch-base-rerun-place.mts'
import type { BaseRerunPoolIo } from './merge-batch-main-red.mts'
import {
  type InfraVerdict,
  assertNever,
  closeExit,
  conclusive,
  inconclusive,
} from './merge-infra-verdict.mts'
import { parseFailedPhases } from './merge-gate-phases.mts'
import { shellQuote } from './pool-remote-run.mts'

const ANSI_RE = /\x1b\[[0-9;]*[A-Za-z]/g
/** worker-gate.sh `phase_record "…" "static: <label>"`: a static-registry check's phase label. */
const STATIC_PHASE_PREFIX = 'static: '

/** Sorted unique root-cause (FAIL) phases of the gate log, by the one phase grammar (`parseFailedPhases`). Pure. */
export function failedGatePhases(text: string): string[] {
  const phases = parseFailedPhases(String(text || '').replace(ANSI_RE, ''))
  return [...new Set(phases.filter(p => p.status === 'FAIL').map(p => p.label))].sort()
}

/** Registry labels a phase row may name: itself (e.g. the unwired ratchet) and its `static: ` suffix. Pure. */
const registryLabels = (phase: string): string[] =>
  phase.startsWith(STATIC_PHASE_PREFIX) ? [phase, phase.slice(STATIC_PHASE_PREFIX.length)] : [phase]

/** One base re-run of failing phases: each phase present in the base registry, red or clean there. */
export interface BaseChecks {
  /** Phase -> `true` when the base check failed (exit 1), `false` when it passed; absent: base never declares it. */
  readonly failing: ReadonlyMap<string, boolean>
}
export type BaseChecksRerun = InfraVerdict<BaseChecks>
export type RerunChecksOnBase = (req: {
  readonly repo: string
  readonly baseSha: string
  readonly phases: readonly string[]
}) => Promise<BaseChecksRerun>

const EXIT_SENTINEL = 'KOVO_BASE_CHECKS_EXIT='
const LISTED_SENTINEL = 'KOVO_BASE_CHECKS_LISTED='
const RESULT_PREFIX = 'KOVO_BASE_CHECK='
const REGISTRY_FAILED = 'KOVO_BASE_CHECKS_REGISTRY_FAILED'

/** The base checkout's wall cap for a check re-run: one gate's registered wall budget (a subset of that gate). */
const checksWallMs = (): number => resolveMergeGateHangBudget('remoteGateWallMs', process.env)

/** The base-side shell command (cwd: a base checkout): list, filter, run, then the sentinels; always exits 0. Pure. */
export function baseChecksCmd(baseSha: string, phases: readonly string[], wallMs: number): string {
  const wanted = [...new Set(phases.flatMap(registryLabels))].sort()
  const filter =
    "const w=new Set(JSON.parse(process.argv[1]));let o='';" +
    "for(const l of require('fs').readFileSync(0,'utf8').split('\\n'))if(l&&w.has(l.split('\\t')[0]))o+=l+'\\n';" +
    'process.stdout.write(o)'
  const compact =
    "for(const r of JSON.parse(require('fs').readFileSync(process.argv[1],'utf8')).results)" +
    `console.log(${JSON.stringify(RESULT_PREFIX)}+JSON.stringify({label:r.label,code:r.code}))`
  const wallSec = Math.max(1, Math.ceil(wallMs / 1000))
  return [
    `export KOVO_GATE_BASE_REF=${shellQuote(baseSha)}`,
    'd=$(mktemp -d)',
    'if bash scripts/worker-gate.sh --print-static-checks --with-unwired > "$d/all.tsv"; then',
    `  node -e ${shellQuote(filter)} ${shellQuote(JSON.stringify(wanted))} < "$d/all.tsv" > "$d/specs.tsv"`,
    `  echo "${LISTED_SENTINEL}$(grep -c . "$d/specs.tsv")"`,
    '  if [ -s "$d/specs.tsv" ]; then',
    `    timeout -s KILL ${wallSec} node scripts/run-static-checks.ts --specs "$d/specs.tsv" --json > "$d/out.json"`,
    `    echo "${EXIT_SENTINEL}$?"`,
    `    node -e ${shellQuote(compact)} "$d/out.json"`,
    `  else echo "${EXIT_SENTINEL}0"; fi`,
    `else echo "${REGISTRY_FAILED}"; fi`,
    'rm -rf "$d"; exit 0',
  ].join('\n')
}

/** Parse the base-side command's output for `phases`; anything short of a complete run is inconclusive. Pure. */
export function parseBaseChecks(
  out: string,
  phases: readonly string[],
  where: string,
): BaseChecksRerun {
  const lines = String(out || '')
    .split('\n')
    .map(l => l.replace(ANSI_RE, '').trim())
  const label = `base check re-run @${where}`
  if (lines.includes(REGISTRY_FAILED))
    return inconclusive('setup', `${label}: worker-gate.sh --print-static-checks failed on base`)
  const listed = lines.find(l => l.startsWith(LISTED_SENTINEL))
  const exit = lines.find(l => l.startsWith(EXIT_SENTINEL))
  if (listed === undefined || exit === undefined)
    return inconclusive('no_verdict', `${label}: ended without a completion sentinel`)
  const rc = Number(exit.slice(EXIT_SENTINEL.length))
  if (rc !== 0 && rc !== 1) return inconclusive('no_verdict', `${label}: runner exit ${rc}`)
  const results = new Map<string, number>()
  for (const l of lines.filter(x => x.startsWith(RESULT_PREFIX))) {
    try {
      const r = JSON.parse(l.slice(RESULT_PREFIX.length)) as { label?: unknown; code?: unknown }
      if (typeof r.label === 'string' && typeof r.code === 'number') results.set(r.label, r.code)
    } catch (err) {
      return inconclusive(
        'no_verdict',
        `${label}: malformed result line (${(err as Error).message})`,
      )
    }
  }
  if (results.size !== Number(listed.slice(LISTED_SENTINEL.length).trim()))
    return inconclusive(
      'no_verdict',
      `${label}: ${results.size} result(s) for ${listed} listed check(s)`,
    )
  const failing = new Map<string, boolean>()
  for (const phase of phases) {
    const hit = registryLabels(phase).find(l => results.has(l))
    if (hit === undefined) continue
    const code = results.get(hit)!
    if (code !== 0 && code !== 1)
      return inconclusive('no_verdict', `${label}: ${hit} exited ${code} (no verdict)`)
    failing.set(phase, code === 1)
  }
  return conclusive({ failing })
}

const git = (cwd: string, args: string[]) =>
  spawnSync('git', args, { cwd, encoding: 'utf8', env: ensureKovoTmpEnv(), maxBuffer: 16 << 20 })

/** The base-side command in a detached worktree here (`local` enabled). */
async function runInLocalWorktree(
  repo: string,
  baseSha: string,
  cmd: string,
): Promise<InfraVerdict<string>> {
  const wt = mkdtempSync(join(resolveKovoTmpDir(), 'kovo-merge-batch-main-red-checks-'))
  rmSync(wt, { recursive: true, force: true })
  try {
    const add = git(repo, ['worktree', 'add', '--quiet', '--detach', wt, baseSha])
    if (add.status !== 0)
      return inconclusive('setup', `worktree add rc=${add.status}: ${add.stderr.trim()}`)
    try {
      linkWorktreeDeps(repo, wt)
    } catch (err) {
      return inconclusive('setup', `worktree dependency link failed: ${(err as Error).message}`)
    }
    const wallMs = checksWallMs()
    return await new Promise<InfraVerdict<string>>(done => {
      const child = spawn('bash', ['-c', cmd], {
        cwd: wt,
        env: ensureKovoTmpEnv(),
        stdio: ['ignore', 'pipe', 'pipe'],
      })
      const chunks: Buffer[] = []
      child.stdout.on('data', (c: Buffer) => chunks.push(c))
      child.stderr.on('data', (c: Buffer) => chunks.push(c))
      let timedOut = ''
      const timer = setTimeout(() => {
        timedOut = `wall clock ${wallMs}ms`
        child.kill('SIGKILL')
      }, wallMs)
      child.on('error', err => {
        clearTimeout(timer)
        done(inconclusive('spawn', `base check re-run: spawn failed: ${err.message}`))
      })
      child.on('close', (code, signal) => {
        clearTimeout(timer)
        const exit = closeExit(code, signal, timedOut)
        if (exit.kind !== 'exited')
          return done(inconclusive('crash', `base check re-run ended ${exit.kind}`))
        done(conclusive(Buffer.concat(chunks).toString('utf8')))
      })
    })
  } finally {
    git(repo, ['worktree', 'remove', '--force', wt])
    rmSync(wt, { recursive: true, force: true })
  }
}

/**
 * The base-side command on one merge-gate-class pool node (`local` parked; merge-batch-base-rerun-place: worker
 * saturation waits for a gate slot within the run's wall budget, never refuses); unplaced (no online node, or no slot
 * within the budget) / faulted is inconclusive, never a local run.
 */
async function runOnPoolNode(
  repo: string,
  baseSha: string,
  cmd: string,
  io: BaseRerunPoolIo,
): Promise<InfraVerdict<string>> {
  const { runOnPlacedPoolNodeAtRef } = await import('./post-job-remote-offload.mts')
  const { LANDING_GIT_TIMEOUT_MS } = await import('./merge-batch-publish.mts')
  try {
    const timeoutMs = checksWallMs() + LANDING_GIT_TIMEOUT_MS
    const [scheduler, gate] = [await io.scheduler(), await io.gate()]
    const label = 'base-check-rerun'
    const place = gatePlacement(gate, { label, budgetMs: timeoutMs, say: io.say })
    const run = { label, cwd: repo, baseRef: baseSha, argv: ['bash', '-c', cmd], writes: [] }
    const via = {
      jobKind: 'merge-gate',
      timeoutMs,
      env: ensureKovoTmpEnv(),
      scheduler,
      say: io.say,
    }
    const out = await runOnPlacedPoolNodeAtRef({ ...run, ...via }, place)
    switch (out.where) {
      case 'unplaced':
        return inconclusive('remote', `no pool node ran the base check re-run: ${out.reason}`)
      case 'remote':
        if (out.result.status !== 0)
          return inconclusive(
            'crash',
            `base check re-run @${out.node} remote-exec exit=${out.result.status ?? 'signal'}`,
          )
        return conclusive(`${out.result.stderr}\n${out.result.stdout}`)
      default:
        return assertNever(out)
    }
  } catch (err) {
    return inconclusive('remote', `pool base check re-run faulted: ${(err as Error).message}`)
  }
}

/** Re-run `phases` on `baseSha` through the base's own gate registry: here, or on a pool node when `local` is parked. */
export function makeRerunChecksOnBase(io: BaseRerunPoolIo): RerunChecksOnBase {
  return async ({ repo, baseSha, phases }) => {
    if (io.git(repo, ['cat-file', '-e', `${baseSha}^{commit}`], '').status !== 0)
      return inconclusive('setup', `base ${baseSha} is not a commit of ${repo}`)
    const cmd = baseChecksCmd(baseSha, phases, checksWallMs())
    const { isLocalNodeDisabled } = await import('./post-job-remote-offload.mts')
    let pool: boolean
    try {
      pool = isLocalNodeDisabled()
    } catch (err) {
      return inconclusive('setup', `pool registry unreadable (${(err as Error).message})`)
    }
    const ran = pool
      ? await runOnPoolNode(repo, baseSha, cmd, io)
      : await runInLocalWorktree(repo, baseSha, cmd)
    return ran.kind === 'conclusive'
      ? parseBaseChecks(ran.value, phases, pool ? 'pool' : 'local')
      : ran
  }
}

/** The production base check re-run: the real pool-scheduler transport (loaded lazily), routing lines on stderr. */
export const rerunChecksOnBase: RerunChecksOnBase = makeRerunChecksOnBase({
  git: spawnGit,
  scheduler: async () => (await import('./post-job-remote-offload.mts')).spawnPoolScheduler,
  gate: loadBaseRerunGate,
  say: line => process.stderr.write(`${line}\n`),
})

/** What the base says about a gate's failing phases. */
export type BaseCheckVerdict =
  | { readonly kind: 'none' }
  | { readonly kind: 'branch'; readonly clean: readonly string[] }
  | { readonly kind: 'red'; readonly red: readonly string[]; readonly unmatched: readonly string[] }
  | { readonly kind: 'inconclusive'; readonly detail: string }

type PhaseOnBase = 'red' | 'clean' | 'absent'

export function createBaseCheckClassifier(opts: {
  readonly repo: string
  readonly rerunChecksOnBase: RerunChecksOnBase
  readonly say: (line: string) => void
}) {
  const memo = new Map<string, Map<string, PhaseOnBase>>() // baseSha -> phase -> outcome (conclusive runs only)
  return async (baseSha: string, phases: readonly string[]): Promise<BaseCheckVerdict> => {
    if (!phases.length) return { kind: 'none' }
    const known = memo.get(baseSha) ?? new Map<string, PhaseOnBase>()
    memo.set(baseSha, known)
    const unknown = phases.filter(p => !known.has(p))
    if (unknown.length) {
      const r = await opts.rerunChecksOnBase({ repo: opts.repo, baseSha, phases: unknown })
      if (r.kind === 'inconclusive') {
        const detail = `base check re-run on ${baseSha.slice(0, 8)} inconclusive (${r.fault}: ${r.detail})`
        opts.say(`merge-batch: ${detail}`)
        return { kind: 'inconclusive', detail }
      }
      for (const p of unknown) {
        const f = r.value.failing.get(p)
        known.set(p, f === undefined ? 'absent' : f ? 'red' : 'clean')
      }
    }
    const pick = (o: PhaseOnBase) => phases.filter(p => known.get(p) === o)
    const [red, clean, unmatched] = [pick('red'), pick('clean'), pick('absent')]
    if (clean.length) return { kind: 'branch', clean }
    if (!red.length) return { kind: 'none' }
    opts.say(`MAIN_RED_CHECKS base=${baseSha.slice(0, 8)} red=${red.join(' | ')}`)
    return { kind: 'red', red, unmatched }
  }
}
