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
 *     is `inconclusive` (base state unknown: never blame, never red). The `typecheck` phase, which the static registry
 *     does not declare, re-runs beside them as the gate runs it.
 *   - makeRerunChecksAtCommits(): the same re-run at several commits (the base, then base + each member of a red batch:
 *     merge-batch-static-attribution) in ONE pool placement, never on this host. A carrier commit (the base tree, every
 *     commit a parent) ships them all; the node checks each one out in turn.
 *   - createBaseCheckClassifier(): per-run memo (baseSha -> phase -> red / clean / absent) and the verdict:
 *     `none` (no failing phase is a base check), `branch` (>= 1 failing check passes on base), `red` (every one fails
 *     on base; `unmatched` lists failing phases the base registry does not declare, or was not asked), or
 *     `inconclusive`. A typecheck costs the base a whole `tsc`, so the caller says when it is worth one.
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
  type InfraFault,
  type InfraVerdict,
  assertNever,
  closeExit,
  conclusive,
  gateVerdict,
  inconclusive,
} from './merge-infra-verdict.mts'
import { GATE_PHASE_EXITS, parseFailedPhases } from './merge-gate-phases.mts'
import { HEAP_PLAN_JS } from './merge-train-claim-typecheck.mts'
import { shellQuote } from './pool-remote-run.mts'

const ANSI_RE = /\x1b\[[0-9;]*[A-Za-z]/g
/** worker-gate.sh `phase_record "…" "static: <label>"`: a static-registry check's phase label. */
const STATIC_PHASE_PREFIX = 'static: '
/** worker-gate.sh `phase_record` label of the typecheck phase (not a static-registry check). */
const TYPECHECK_PHASE = 'typecheck'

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

/** The checks of every requested commit, keyed by commit; conclusive only when each one is. */
export type ChecksAtCommitsRerun = InfraVerdict<ReadonlyMap<string, BaseChecks>>
export type RerunChecksAtCommits = (req: {
  readonly repo: string
  /** What the checks diff against (`KOVO_GATE_BASE_REF`), like the gate that failed. */
  readonly baseSha: string
  readonly commits: readonly string[]
  readonly phases: readonly string[]
}) => Promise<ChecksAtCommitsRerun>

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

const COMMIT_SENTINEL = 'KOVO_CHECKS_AT='
const CHECKOUT_FAILED = 'KOVO_CHECKS_CHECKOUT_FAILED'
const TYPECHECK_SENTINEL = 'KOVO_CHECKS_TYPECHECK_EXIT='

/** Shell function `types`: the gate's typecheck of the checkout (its heap plan, its entry), then its exit sentinel. */
const typecheckFn = (baseSha: string, wallMs: number): string[] => [
  'types() (',
  `  export KOVO_GATE_BASE_REF=${shellQuote(baseSha)}`,
  '  rc=127', // never ran: exitFault reads it as a spawn fault, no verdict
  '  if [ -f tsconfig.json ] && [ -f scripts/lib/incremental-tsc.mts ] &&',
  `    h=$(bash scripts/worker-gate.sh --print-parallelism | node -e ${shellQuote(HEAP_PLAN_JS)}); then`,
  '    [ -z "$h" ] || export NODE_OPTIONS="${NODE_OPTIONS:+$NODE_OPTIONS }--max-old-space-size=$h"',
  `    timeout -s KILL ${Math.max(1, Math.ceil(wallMs / 1000))} node scripts/lib/incremental-tsc.mts --gate >/dev/null 2>&1`,
  '    rc=$?',
  '  fi',
  `  echo "${TYPECHECK_SENTINEL}$rc"`,
  ')',
]

/** Shell definitions, and the calls that run `phases` in the checkout they are made in. Pure. */
function phaseSteps(
  baseSha: string,
  phases: readonly string[],
  wallMs: number,
): { readonly defs: readonly string[]; readonly calls: readonly string[] } {
  const registry = phases.filter(p => p !== TYPECHECK_PHASE)
  const types = phases.includes(TYPECHECK_PHASE)
  return {
    defs: [
      ...(registry.length ? [`checks() (\n${baseChecksCmd(baseSha, registry, wallMs)}\n)`] : []),
      ...(types ? typecheckFn(baseSha, wallMs) : []),
    ],
    calls: [...(registry.length ? ['checks'] : []), ...(types ? ['types'] : [])],
  }
}

/**
 * `phases` at each of `commits` in one checkout: check it out, run, next; then HEAD goes back where it was (a moved
 * HEAD would be pulled back as the job's result). Every check diffs against `baseSha`. Always exits 0. Pure.
 */
function commitChecksCmd(
  baseSha: string,
  commits: readonly string[],
  phases: readonly string[],
  wallMs: number,
): string {
  const { defs, calls } = phaseSteps(baseSha, phases, wallMs)
  return [
    'head=$(git symbolic-ref -q --short HEAD || git rev-parse HEAD)',
    'go() { git -c core.hooksPath=/dev/null checkout --quiet --force "$@"; }',
    `trap 'go "$head"' EXIT`,
    ...defs,
    `for c in ${commits.map(shellQuote).join(' ')}; do`,
    `  echo "${COMMIT_SENTINEL}$c"`,
    `  if go --detach "$c"; then ${calls.join('; ')}; else echo "${CHECKOUT_FAILED}"; fi`,
    'done',
    'exit 0',
  ].join('\n')
}

/** What `phaseSteps` printed in one checkout. Pure. */
function parsePhaseSteps(
  section: string,
  phases: readonly string[],
  where: string,
): BaseChecksRerun {
  const lines = section.split('\n').map(l => l.replace(ANSI_RE, '').trim())
  if (lines.includes(CHECKOUT_FAILED)) return inconclusive('setup', `${where}: checkout failed`)
  const registry = phases.filter(p => p !== TYPECHECK_PHASE)
  const failing = new Map<string, boolean>()
  if (registry.length) {
    const checks = parseBaseChecks(section, registry, where)
    if (checks.kind === 'inconclusive') return checks
    for (const [p, red] of checks.value.failing) failing.set(p, red)
  }
  if (phases.includes(TYPECHECK_PHASE)) {
    const rc = lines.find(l => l.startsWith(TYPECHECK_SENTINEL))
    if (rc === undefined)
      return inconclusive('no_verdict', `typecheck @${where}: ended without a completion sentinel`)
    const code = Number(rc.slice(TYPECHECK_SENTINEL.length))
    const v = gateVerdict(code, `typecheck @${where}`, GATE_PHASE_EXITS)
    if (v.kind === 'inconclusive') return v
    failing.set(TYPECHECK_PHASE, v.value === 'fail')
  }
  return conclusive({ failing })
}

/** Every commit's checks, or inconclusive when any one of them has no complete verdict. Pure. */
function parseCommitChecks(
  out: string,
  commits: readonly string[],
  phases: readonly string[],
): ChecksAtCommitsRerun {
  const sections = `\n${out}`.split(`\n${COMMIT_SENTINEL}`).slice(1)
  const at = new Map<string, BaseChecks>()
  for (const commit of commits) {
    const where = commit.slice(0, 12)
    const own = sections.filter(s => s.split('\n', 1)[0]!.trim() === commit)
    if (own.length !== 1)
      return inconclusive('no_verdict', `checks @${where}: ${own.length} sections in the output`)
    const parsed = parsePhaseSteps(own[0]!, phases, where)
    if (parsed.kind === 'inconclusive') return parsed
    at.set(commit, parsed.value)
  }
  return conclusive(at)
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
  label: 'base-check-rerun' | 'static-attribution',
  io: BaseRerunPoolIo,
): Promise<InfraVerdict<string>> {
  const { runOnPlacedPoolNodeAtRef } = await import('./post-job-remote-offload.mts')
  const { LANDING_GIT_TIMEOUT_MS } = await import('./merge-batch-publish.mts')
  try {
    const timeoutMs = checksWallMs() + LANDING_GIT_TIMEOUT_MS
    const [scheduler, gate] = [await io.scheduler(), await io.gate()]
    const place = gatePlacement(gate, { label, budgetMs: timeoutMs, say: io.say })
    const run = { label, cwd: repo, baseRef: baseSha, argv: ['bash', '-c', cmd], writes: [] }
    const via = {
      jobKind: 'merge-gate',
      requiredCap: null,
      wait: null,
      timeoutMs,
      env: ensureKovoTmpEnv(),
      scheduler,
      say: io.say,
    }
    const out = await runOnPlacedPoolNodeAtRef({ ...run, ...via }, place)
    switch (out.where) {
      case 'unplaced':
        return inconclusive('unplaced', `no pool node ran the ${label}: ${out.reason}`)
      case 'remote':
        if (out.result.status !== 0)
          return inconclusive(
            'crash',
            `${label} @${out.node} remote-exec exit=${out.result.status ?? 'signal'}`,
          )
        return conclusive(`${out.result.stderr}\n${out.result.stdout}`)
      default:
        return assertNever(out)
    }
  } catch (err) {
    return inconclusive('remote', `pool ${label} faulted: ${(err as Error).message}`)
  }
}

/** Re-run `phases` on `baseSha` through the base's own gate registry: here, or on a pool node when `local` is parked. */
export function makeRerunChecksOnBase(io: BaseRerunPoolIo): RerunChecksOnBase {
  return async ({ repo, baseSha, phases }) => {
    if (io.git(repo, ['cat-file', '-e', `${baseSha}^{commit}`], '').status !== 0)
      return inconclusive('setup', `base ${baseSha} is not a commit of ${repo}`)
    const { defs, calls } = phaseSteps(baseSha, phases, checksWallMs())
    const cmd = [...defs, ...calls, 'exit 0'].join('\n')
    const { isLocalNodeDisabled } = await import('./post-job-remote-offload.mts')
    let pool: boolean
    try {
      pool = isLocalNodeDisabled()
    } catch (err) {
      return inconclusive('setup', `pool registry unreadable (${(err as Error).message})`)
    }
    const ran = pool
      ? await runOnPoolNode(repo, baseSha, cmd, 'base-check-rerun', io)
      : await runInLocalWorktree(repo, baseSha, cmd)
    return ran.kind === 'conclusive'
      ? parsePhaseSteps(ran.value, phases, pool ? 'pool' : 'local')
      : ran
  }
}

const CARRIER_IDENTITY = [
  '-c',
  'user.name=kovo-static-attribution',
  '-c',
  'user.email=static-attribution@kovo.invalid',
]

/** Re-run `phases` at every commit of `commits` in one pool placement (never this host, whatever the registry says). */
export function makeRerunChecksAtCommits(io: BaseRerunPoolIo): RerunChecksAtCommits {
  return async ({ repo, baseSha, commits, phases }) => {
    const parents = [...new Set([baseSha, ...commits])].flatMap(c => ['-p', c])
    const msg = 'static attribution carrier'
    const args = [...CARRIER_IDENTITY, 'commit-tree', `${baseSha}^{tree}`, ...parents, '-m', msg]
    const made = io.git(repo, args, '')
    const carrier = made.stdout.trim()
    if (made.status !== 0 || !carrier)
      return inconclusive('setup', `carrier commit-tree rc=${made.status}: ${made.stderr.trim()}`)
    const cmd = commitChecksCmd(baseSha, commits, phases, checksWallMs())
    const ran = await runOnPoolNode(repo, carrier, cmd, 'static-attribution', io)
    return ran.kind === 'conclusive' ? parseCommitChecks(ran.value, commits, phases) : ran
  }
}

/** The production pool I/O: the real pool-scheduler transport (loaded lazily), routing lines on stderr. */
const PRODUCTION_IO: BaseRerunPoolIo = {
  git: spawnGit,
  scheduler: async () => (await import('./post-job-remote-offload.mts')).spawnPoolScheduler,
  gate: loadBaseRerunGate,
  say: line => process.stderr.write(`${line}\n`),
}
export const rerunChecksOnBase: RerunChecksOnBase = makeRerunChecksOnBase(PRODUCTION_IO)
export const rerunChecksAtCommits: RerunChecksAtCommits = makeRerunChecksAtCommits(PRODUCTION_IO)

/** What the base says about a gate's failing phases. */
export type BaseCheckVerdict =
  | { readonly kind: 'none' }
  | { readonly kind: 'branch'; readonly clean: readonly string[] }
  | { readonly kind: 'red'; readonly red: readonly string[]; readonly unmatched: readonly string[] }
  | { readonly kind: 'inconclusive'; readonly fault: InfraFault; readonly detail: string }

/** Whether a failing `typecheck` phase is re-run on the base, or left unmatched (normal blame). */
export type TypecheckOnBase = 'rerun' | 'not_asked'

type PhaseOnBase = 'red' | 'clean' | 'absent'

export function createBaseCheckClassifier(opts: {
  readonly repo: string
  readonly rerunChecksOnBase: RerunChecksOnBase
  readonly say: (line: string) => void
}) {
  const memo = new Map<string, Map<string, PhaseOnBase>>() // baseSha -> phase -> outcome (conclusive runs only)
  return async (
    baseSha: string,
    phases: readonly string[],
    typecheck: TypecheckOnBase,
  ): Promise<BaseCheckVerdict> => {
    if (!phases.length) return { kind: 'none' }
    const known = memo.get(baseSha) ?? new Map<string, PhaseOnBase>()
    memo.set(baseSha, known)
    const asked = phases.filter(p => p !== TYPECHECK_PHASE || typecheck === 'rerun')
    const unknown = asked.filter(p => !known.has(p))
    if (unknown.length) {
      const r = await opts.rerunChecksOnBase({ repo: opts.repo, baseSha, phases: unknown })
      if (r.kind === 'inconclusive') {
        const detail = `base check re-run on ${baseSha.slice(0, 8)} inconclusive (${r.fault}: ${r.detail})`
        opts.say(`merge-batch: ${detail}`)
        return { kind: 'inconclusive', fault: r.fault, detail }
      }
      for (const p of unknown) {
        const f = r.value.failing.get(p)
        known.set(p, f === undefined ? 'absent' : f ? 'red' : 'clean')
      }
    }
    const pick = (o: PhaseOnBase) => phases.filter(p => (known.get(p) ?? 'absent') === o)
    const [red, clean, unmatched] = [pick('red'), pick('clean'), pick('absent')]
    if (clean.length) return { kind: 'branch', clean }
    if (!red.length) return { kind: 'none' }
    opts.say(`MAIN_RED_CHECKS base=${baseSha.slice(0, 8)} red=${red.join(' | ')}`)
    return { kind: 'red', red, unmatched }
  }
}
