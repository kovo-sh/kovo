/**
 * Docs-only lane (NORMAL-LANE-STARVE: b). A ticket whose diff the ONE docs classifier (worker-gate.sh `--print-plan`
 * `FAST_LANE=docs-only`, read through pre-enqueue-tree-check.mts `isDocsLane`) calls docs-only never waits for its
 * priority turn: the enqueue records `docsOnly` on the ticket and starts the existing operator fast lane for it
 * (`merge-queue-daemon.mjs --fast-lane <branch>`, merge-train-stall.mts `runFastLane`). That fast lane publishes its
 * wait marker (merge-train-fast-lane-wait.mts), every rolling-train consumer yields at its next cycle boundary, and
 * the fast lane lands the branch and settles its ticket. The ticket stays queued meanwhile, so a fast lane that dies
 * leaves it to the plain train (never stranded). Classification runs in a private detached checkout of the ticket
 * head against main (pre-enqueue-tree-attestation.mts `inTipWorktree`, the attestation planner's checkout: never a
 * shared gate slot); any failure there is `unclassified`: the ticket keeps its lane.
 *
 * Only a docs plan takes the fast lane: the fast lane ignores ticket priority (consumers yield to its wait marker while
 * it holds the consumer flock through a whole merge-batch run), which is bounded only because a docs-only head's
 * merged-tree gate is the short docs plan. A head the gate plans as code is a `code` decision and rides the priority
 * line, so a queued critical ticket is never held behind its code gate. That includes a pure test cut whose mini gate
 * passes (SYSTEMATIC-HATCHET, merge-batch-test-deletion.mts `testDeletionVerdict`): its verdict is carried on the
 * `code` decision and logged (`test_deletion=passed mini_gate=<steps>`), never a lane jump.
 */
import { spawn, spawnSync } from 'node:child_process'
import { closeSync, mkdirSync, openSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { assertNever, type ChildExit, childVerdict, closeExit } from './merge-infra-verdict.mts'
import { type GateLaneHint, gateLaneHintOfPlan } from './merge-train-lane-hint.mts'
import { inTipWorktree, type TreeGit } from './pre-enqueue-tree-attestation.mts'
import { gateLane, isDocsPlan } from './pre-enqueue-tree-check.mts'
import { type TestDeletionVerdict, testDeletionVerdict } from './merge-batch-test-deletion.mts'

type Env = NodeJS.ProcessEnv

const DAEMON = join(dirname(fileURLToPath(import.meta.url)), '..', 'merge-queue-daemon.mjs')

/**
 * The classifier's verdict on one ticket head. Only `docs-only` (a docs plan) takes the fast lane. A `code` head
 * carries the same plan's gate-lane hint (merge-train-lane-hint.mts; null when the plan was unavailable or
 * off-contract) and its test-cut verdict (`none` for any diff that is not a pure test cut).
 */
export type DocsLaneDecision =
  | { readonly kind: 'docs-only' }
  | {
      readonly kind: 'code'
      readonly gateLane: GateLaneHint | null
      readonly testDeletion: TestDeletionVerdict
    }
  | { readonly kind: 'unclassified'; readonly reason: string }

/** The ticket's gate-lane hint from its decision: a docs-only head skips the fast suite (`scoped`). */
export function decisionGateLane(d: DocsLaneDecision): GateLaneHint | null {
  switch (d.kind) {
    case 'docs-only':
      return 'scoped'
    case 'code':
      return d.gateLane
    case 'unclassified':
      return null
    default:
      return assertNever(d)
  }
}

/** A started docs fast lane (`null` from launchDocsLane: none started). */
export interface DocsFastLane {
  readonly pid: number
  readonly log: string
}

/** A crashed / unspawnable git is inconclusive, so `ok` is false (the classifier then reports `unclassified`). */
const git: TreeGit = (cwd, args) => {
  const r = spawnSync('git', args, { cwd, encoding: 'utf8' })
  const exit = r.error ? spawnErrorExit(r.error) : closeExit(r.status, r.signal, '')
  const v = childVerdict(exit, `git ${args[0] ?? ''}`, code => code === 0)
  return { ok: v.kind === 'conclusive' && v.value, out: String(r.stdout ?? '').trim() }
}

const spawnErrorExit = (err: Error): ChildExit => ({ kind: 'spawn_error', message: err.message })

/** worker-gate.sh's lane for `main...head` (the gate's own `--print-plan`, run ONCE in a checkout of `head`). */
export async function classifyDocsLane(input: {
  readonly repo: string
  /** `refs/heads/main` sha (null when unresolvable: unclassified). */
  readonly mainSha: string | null
  readonly head: string
  readonly env: Env
}): Promise<DocsLaneDecision> {
  if (!input.mainSha) return { kind: 'unclassified', reason: 'main_unresolvable' }
  const mainSha = input.mainSha
  const tip = { repo: input.repo, baseSha: mainSha, tipSha: input.head, baseRef: 'main', git }
  const r = await inTipWorktree(tip, async wt => {
    const run = (cmd: string, args: string[], extra: Env) =>
      spawnSync(cmd, args, {
        cwd: wt,
        env: { ...input.env, ...extra },
        encoding: 'utf8',
        maxBuffer: 64 << 20,
      })
    const plan = gateLane(mainSha, run)
    const cut = isDocsPlan(plan) ? null : testDeletionVerdict({ wt, mainSha, env: input.env })
    return { ok: true as const, plan, cut }
  })
  if (!r.ok) return { kind: 'unclassified', reason: r.reason }
  if (r.cut === null) return { kind: 'docs-only' }
  return { kind: 'code', gateLane: gateLaneHintOfPlan(r.plan), testDeletion: r.cut }
}

/** ` test_deletion=...` suffix of a code head's test-cut verdict ('' when the diff is not a pure test cut). */
function testDeletionSuffix(v: TestDeletionVerdict): string {
  switch (v.kind) {
    case 'none':
      return ''
    case 'refused':
      return ` test_deletion=${v.reason.replace(/\s+/g, '_')}`
    case 'passed':
      return ` test_deletion=passed mini_gate=${v.miniGate.join(',')}`
    default:
      return assertNever(v)
  }
}

/** Start `merge-queue-daemon.mjs --fast-lane <branch>` detached (its output appended to `<logDir>/docs-lane-*.log`). */
export function launchDocsLane(input: {
  readonly repo: string
  readonly branch: string
  /** The rolling train's push decision (merge-train-queue.mjs `trainPush`): the fast lane pushes iff the train does. */
  readonly push: boolean
  readonly logDir: string
  readonly env: Env
}): DocsFastLane | null {
  mkdirSync(input.logDir, { recursive: true })
  const log = join(input.logDir, `docs-lane-${input.branch.replace(/[^\w.-]+/g, '_')}.log`)
  const fd = openSync(log, 'a')
  try {
    const args = [DAEMON, '--fast-lane', input.branch, '--repo', input.repo]
    const child = spawn(process.execPath, input.push ? [...args, '--push'] : args, {
      cwd: input.repo,
      env: input.env,
      detached: true,
      stdio: ['ignore', fd, fd],
    })
    child.on('error', err =>
      process.stderr.write(
        `merge-train-queue: DOCS_LANE_SPAWN_FAILED branch=${input.branch} ${err.message}\n`,
      ),
    )
    child.unref()
    return child.pid === undefined ? null : { pid: child.pid, log }
  } finally {
    closeSync(fd)
  }
}

/**
 * One enqueue log line: `DOCS_LANE branch=<b> sha=<12> decision=<docs-only|code|unclassified>
 * [ reason=<r>][ gate_lane=<hint>][ test_deletion=<refusal|passed mini_gate=<steps>>][ fast_lane_pid=<pid> log=<f>]`.
 */
export function docsLaneLine(input: {
  readonly branch: string
  readonly sha: string
  readonly decision: DocsLaneDecision
  readonly fastLane: DocsFastLane | null
}): string {
  const d = input.decision
  const word = (s: string) => s.replace(/\s+/g, '_')
  const reason = d.kind === 'unclassified' ? ` reason=${word(d.reason)}` : ''
  const hint = d.kind === 'code' && d.gateLane !== null ? ` gate_lane=${d.gateLane}` : ''
  const cut = d.kind === 'code' ? testDeletionSuffix(d.testDeletion) : ''
  const fast = input.fastLane
    ? ` fast_lane_pid=${input.fastLane.pid} log=${input.fastLane.log}`
    : ''
  const sha = input.sha.slice(0, 12)
  return `DOCS_LANE branch=${input.branch} sha=${sha} decision=${d.kind}${reason}${hint}${cut}${fast}`
}

/** Open (queued / in-flight) docs-only tickets, for `--status`. */
export function openDocsLaneTickets(
  entries: readonly {
    readonly branch: string
    readonly state: string
    readonly docsOnly?: unknown
  }[],
): { readonly branch: string; readonly state: string }[] {
  return entries
    .filter(e => e.docsOnly === true && (e.state === 'queued' || e.state === 'in_flight'))
    .map(e => ({ branch: e.branch, state: e.state }))
}

/** `--status` line naming the open docs-only tickets (null when none waits). */
export function docsLaneStatusLine(
  open: readonly { readonly branch: string; readonly state: string }[],
): string | null {
  return open.length
    ? `  docs_lane:           ${open.map(e => `${e.branch} [${e.state}]`).join(', ')}`
    : null
}
