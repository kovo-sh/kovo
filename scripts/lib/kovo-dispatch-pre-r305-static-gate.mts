/**
 * PRE_R305_STATIC_FAIL_FAST (RECALL-GT-TURBO stream A): the fast (~2s wall) structural / custody / contract-change /
 * verdict-flip / prose checks run on the job's worktree BEFORE the R3-05 overlap spawns the reviewer or the merged-tree pre-enqueue
 * child. Before this gate those checks could only fail after the review: the pre-review kernel guard aborts only once
 * the full merged-tree check agrees with it, and that check does not run every one of them (`check-contract-change`
 * leaves the static phase, and the custody / prose suites run only when the impact graph selects them). The
 * branch then spent a 20+ minute Opus review before the merge gate failed it in about 3 seconds.
 *
 * Checks (each runs only when the tree ships it): the gate registry's PRE_R305_STATIC_CHECKS specs, with args
 * exactly as `scripts/worker-gate.sh --print-static-checks` prints them for `KOVO_GATE_BASE_REF=<base>` (one source,
 * no drift), plus one `node --test` per PRE_R305_STATIC_SUITES file. They run concurrently.
 *
 * Verdicts: `fail` is a verdict on the branch. The caller's job-done flake recheck sees it first, then it becomes the
 * typed pre-enqueue merge-failed row that auto-repair routes, and no review runs. `fault` (crash, timeout, unreadable
 * registry, a suite that ran no test) and `not-applicable` (no gate registry or checks in the tree, or no clean
 * worktree at the head) are logged and the overlap continues unchanged: this gate can only stop a review early,
 * never stand in for one. A host whose registry parks `local` runs none of it (`fault`: pre-enqueue-static-ratchets
 * `localHeavyDeferral`).
 *
 * CLI (real-process tests and operators): `node scripts/lib/kovo-dispatch-pre-r305-static-gate.mts --root <wt>
 * --base <ref>` prints the verdict as one JSON line.
 */
import { spawn as nodeSpawn, spawnSync as nodeSpawnSync } from 'node:child_process'
import { existsSync, realpathSync } from 'node:fs'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { specId } from './static-check-specs.mts'
import type { PreEnqueueFailure, PreEnqueueResult } from './pre-enqueue-check.mts'
import {
  type ChildExit,
  childVerdict,
  closeExit,
  gateVerdict,
  type InfraVerdict,
  type VerdictExits,
  NODE_TEST_EXITS,
} from './merge-infra-verdict.mts'
import { CONTRACT_CHANGE_EXITS } from '../check-contract-change.ts'
import { LAYER_BOUNDARIES_EXITS } from './check-layer-boundaries-exits.mts'
import { VERDICT_FLIP_EXITS } from '../check-verdict-flip.ts'
import { kernelLaneOf } from './kernel-lane.mts'
import { gateStaticSpecs, localHeavyDeferral } from './pre-enqueue-static-ratchets.mts'

type Env = Record<string, string | undefined>
type Say = (line: string) => void
type Git = (cwd: string, args: string[]) => { code: number; stdout: string }
type PreEnqueueFailed = Extract<PreEnqueueResult, { ok: false }>

/**
 * Registry spec ids (script basenames) the gate runs, with the failure reason each one reports and the exit
 * vocabulary that script declares next to its main(): layer DAG ratchet, contract-change trailer lint and the
 * verdict-flip trailer guard (DEVEX-FRICTION-FIX b: the kernel lane's most frequent deterministic rejection, otherwise
 * surfaced only after the concurrent review + merged-tree check). A declared fault exit (usage, a failed git read)
 * is a `fault`, never a branch `fail`.
 */
const PRE_R305_STATIC_CHECKS: ReadonlyMap<string, { reason: PreR305Reason; exits: GateExits }> =
  new Map([
    ['check-layer-boundaries', { reason: 'static', exits: LAYER_BOUNDARIES_EXITS }],
    ['check-contract-change', { reason: 'contract-change', exits: CONTRACT_CHANGE_EXITS }],
    ['check-verdict-flip', { reason: 'verdict-flip', exits: VERDICT_FLIP_EXITS }],
  ])
/** Fast suites the gate runs (each < 3s alone): custody body-read guard. */
export const PRE_R305_STATIC_SUITES: readonly string[] = [
  'tests/kernel-custody-view-body-read-guard.test.ts',
]
const GATE_SCRIPT = join('scripts', 'worker-gate.sh')
/** Wall clock of one gate step (each measured < 3s; the bound only catches a hung child). */
const PRE_R305_STEP_TIMEOUT_MS = 60_000
const TAIL_LINES = 40
const GUARD_BASE = 'main'

export type PreR305Reason = 'contract-change' | 'verdict-flip' | 'static' | 'fast-test'
export type PreR305StaticVerdict =
  | { readonly kind: 'not-applicable'; readonly why: string }
  | { readonly kind: 'pass'; readonly steps: number }
  | { readonly kind: 'fail'; readonly failure: PreEnqueueFailure & { reason: PreR305Reason } }
  | { readonly kind: 'fault'; readonly detail: string }

type GateExits = VerdictExits<'pass' | 'fail'>
type Step = {
  label: string
  argv: string[]
  reason: PreR305Reason
  suite: string | null
  exits: GateExits
}
type StepExit = { step: Step; exit: ChildExit; output: string }
export type AsyncSpawn = typeof nodeSpawn

const tail = (text: string) =>
  text
    .split('\n')
    .map(l => l.replace(/\s+$/, ''))
    .filter(l => l.trim())
    .slice(-TAIL_LINES)
/** Top-level tests of a tap run; a file that registers none is reported as one test named by its path. */
const tapTestCount = (output: string, file: string) =>
  [...output.matchAll(/^# Subtest: (.+)$/gm)].filter(m => !m[1]!.endsWith(file)).length

function runStep(step: Step, wt: string, env: Env, spawn: AsyncSpawn): Promise<StepExit> {
  return new Promise(resolve => {
    let output = ''
    const child = spawn(process.execPath, step.argv, {
      cwd: wt,
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: PRE_R305_STEP_TIMEOUT_MS,
      killSignal: 'SIGKILL',
    })
    child.stdout?.setEncoding('utf8').on('data', (c: string) => (output += c))
    child.stderr?.setEncoding('utf8').on('data', (c: string) => (output += c))
    child.once('error', err =>
      resolve({ step, exit: { kind: 'spawn_error', message: err.message }, output }),
    )
    child.once('close', (code, signal) =>
      resolve({ step, exit: closeExit(code, signal, ''), output }),
    )
  })
}

/** A step's exit graded through its callee's declared exit vocabulary (a suite that ran no test names no verdict). */
function stepVerdict({ step, exit, output }: StepExit): InfraVerdict<'pass' | 'fail'> {
  const label = `pre-R3-05 static gate: ${step.label}`
  if (exit.kind !== 'exited') return childVerdict<'pass' | 'fail'>(exit, label, () => null)
  const suite = step.suite
  const exits =
    suite === null
      ? step.exits
      : step.exits.reading((_code, v) =>
          v === 'pass' && tapTestCount(output, suite) === 0 ? null : v,
        )
  return gateVerdict(exit.code, label, exits)
}

/** The gate on the checkout `wt` against `base` (the gate registry's `KOVO_GATE_BASE_REF`). */
export async function runPreR305StaticGate(
  wt: string,
  base: string,
  env: Env,
  spawn: AsyncSpawn = nodeSpawn,
): Promise<PreR305StaticVerdict> {
  if (!existsSync(join(wt, GATE_SCRIPT))) return { kind: 'not-applicable', why: 'no gate registry' }
  // A host whose registry parks `local` runs no check (logged inconclusive; R3-05 and the merge gate still run).
  const parked = localHeavyDeferral('pre-R3-05 static gate', env)
  if (parked) return { kind: 'fault', detail: parked }
  // A parent `node --test` context would make the suites report into it (exit 0) instead of failing.
  const { NODE_TEST_CONTEXT: _parent, ...childEnv } = env
  const stepEnv = { ...childEnv, KOVO_GATE_BASE_REF: base }
  const registry = gateStaticSpecs(wt, base, (cmd, args, extra, timeout) =>
    nodeSpawnSync(cmd, args, {
      cwd: wt,
      env: { ...stepEnv, ...extra },
      encoding: 'utf8',
      timeout,
      killSignal: 'SIGKILL',
    }),
  )
  if (registry.kind === 'inconclusive') return { kind: 'fault', detail: registry.detail }
  const steps: Step[] = [
    ...registry.value.flatMap(s => {
      const check = PRE_R305_STATIC_CHECKS.get(specId(s))
      if (!check || !existsSync(join(wt, s.script))) return []
      return [{ label: s.label, argv: [s.script, ...s.args], ...check, suite: null }]
    }),
    ...PRE_R305_STATIC_SUITES.filter(t => existsSync(join(wt, t))).map(t => ({
      label: t,
      argv: ['--test', '--test-reporter=tap', t],
      reason: 'fast-test' as const,
      suite: t,
      exits: NODE_TEST_EXITS,
    })),
  ]
  if (steps.length === 0) return { kind: 'not-applicable', why: 'no gate checks in the tree' }
  const exits = await Promise.all(steps.map(s => runStep(s, wt, stepEnv, spawn)))
  const failed: StepExit[] = []
  for (const e of exits) {
    // A crash, kill, spawn failure, a declared fault exit or a suite that ran no test is inconclusive: never a
    // verdict on the branch.
    const v = stepVerdict(e)
    if (v.kind === 'inconclusive') {
      const last = tail(e.output).pop()
      return {
        kind: 'fault',
        detail: last === undefined ? v.detail : `${v.detail}: ${last.trim()}`,
      }
    }
    if (v.value === 'fail') failed.push(e)
  }
  if (failed.length === 0) return { kind: 'pass', steps: steps.length }
  const order: readonly PreR305Reason[] = ['contract-change', 'verdict-flip', 'static', 'fast-test']
  const first = order.flatMap(r => failed.filter(f => f.step.reason === r))[0]!
  const headline = (f: StepExit) =>
    tail(f.output).find(l => /\bfail|✖|not ok|error/i.test(l)) ?? tail(f.output).pop() ?? 'failed'
  return {
    kind: 'fail',
    failure: {
      reason: first.step.reason,
      detail: failed.flatMap(f => [`== ${f.step.label}`, ...tail(f.output)]).join('\n'),
      failedFiles: failed.flatMap(f => (f.step.suite ? [f.step.suite] : [])),
      firstError: `${first.step.label}: ${headline(first).trim()}`,
    },
  }
}

/**
 * The overlap's pre-R3-05 gate for a job: runs on `job.localWorktree` only when it is checked out clean at `head`
 * and the branch touches the kernel lane (the jobs an R3-05 review would be spent on). Returns the failure as a
 * pre-enqueue merge-failed result, else null (pass / not applicable / fault, each logged).
 */
export async function preR305StaticGate(
  job: { stream: string; localWorktree?: string | null },
  deps: { git: Git; repoRoot: string; say: Say; env: Env; spawn?: AsyncSpawn },
  head: string | null,
): Promise<PreEnqueueFailed | null> {
  const { git, repoRoot, say, env } = deps
  const tag = `[kovo-dispatch] PRE_R305_STATIC_FAIL_FAST job=${job.stream} head=${head ? head.slice(0, 12) : '-'}`
  const wt = job.localWorktree
  const skip = (why: string) => (say(`${tag} skipped=${JSON.stringify(why)}`), null)
  if (!wt || !head || !existsSync(wt)) return skip('no local worktree')
  if (git(wt, ['rev-parse', 'HEAD']).stdout !== head) return skip('worktree not at branch head')
  const dirty = git(wt, ['status', '--porcelain', '--untracked-files=no'])
  if (dirty.code !== 0 || dirty.stdout) return skip('worktree dirty')
  const changed = git(repoRoot, ['diff', '--name-only', `${GUARD_BASE}...${head}`])
  if (changed.code !== 0) return skip(`cannot diff ${GUARD_BASE}...${head}`)
  if (kernelLaneOf(wt, changed.stdout.split('\n').filter(Boolean)).length === 0)
    return skip('no kernel-lane files')
  const startedAt = Date.now()
  const v = await runPreR305StaticGate(wt, GUARD_BASE, env, deps.spawn)
  const ms = Date.now() - startedAt
  switch (v.kind) {
    case 'not-applicable':
      return skip(v.why)
    case 'fault':
      say(`${tag} inconclusive elapsed_ms=${ms} ${v.detail}`)
      return null
    case 'pass':
      say(`${tag} ok=1 steps=${v.steps} elapsed_ms=${ms}`)
      return null
    case 'fail': {
      const { failure } = v
      say(`${tag} ok=0 reason=${failure.reason} failed=${failure.failedFiles.join(',') || '-'}`)
      const stats = { elapsedMs: ms, selected: failure.failedFiles.length, deferredBuild: 0 }
      return { ok: false, ...failure, ...stats, selection: 'pre-r305-static-gate' }
    }
    default:
      return assertNever(v)
  }
}

/**
 * The job-done line for a branch whose R3-05 review PASSED but whose pre-enqueue check failed on a non-kernel check
 * (or deferred to the train): the review memo stays recorded against the kernel-diff fingerprint, so the repair's
 * re-dispatch reuses it (KERNEL_REVIEW_MEMO_HIT) and does not run a second review while the kernel bytes are
 * unchanged. Null when the review did not pass or the check passed.
 */
export function reviewMemoPreservedLine(
  stream: string,
  review: { ok: boolean },
  pre: PreEnqueueResult | null,
): string | null {
  if (!review.ok || !pre || pre.ok) return null
  return (
    `[kovo-dispatch] KERNEL_REVIEW_MEMO_PRESERVED job=${stream} pre_enqueue_reason=${pre.reason} ` +
    '(R3-05 passed; a repair that leaves the kernel lane unchanged reuses the review memo)'
  )
}

function assertNever(x: never): never {
  throw new Error(`pre-R3-05 static gate: unhandled verdict ${JSON.stringify(x)}`)
}

const isMain =
  process.argv[1] !== undefined &&
  existsSync(process.argv[1]) &&
  pathToFileURL(realpathSync(process.argv[1])).href === import.meta.url
if (isMain) {
  const arg = (flag: string) => {
    const at = process.argv.indexOf(flag)
    return at > 0 ? process.argv[at + 1] : undefined
  }
  const root = arg('--root')
  const base = arg('--base')
  if (!root || !base) {
    process.stderr.write('usage: kovo-dispatch-pre-r305-static-gate.mts --root <wt> --base <ref>\n')
    process.exitCode = 2
  } else {
    void runPreR305StaticGate(root, base, process.env).then(v => {
      process.stdout.write(`${JSON.stringify(v)}\n`)
      process.exitCode = v.kind === 'fail' ? 1 : 0
    })
  }
}
