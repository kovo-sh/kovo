/**
 * Docs-only lane (NORMAL-LANE-STARVE: b). A ticket whose diff the ONE docs classifier (worker-gate.sh `--print-plan`
 * `FAST_LANE=docs-only`, read through pre-enqueue-tree-check.mts `isDocsLane`) calls docs-only never waits for its
 * priority turn: the enqueue records `docsOnly` on the ticket and starts the existing operator fast lane for it
 * (`merge-queue-daemon.mjs --fast-lane <branch>`, merge-train-stall.mts `runFastLane`). That fast lane publishes its
 * wait marker (merge-train-fast-lane-wait.mts), every rolling-train consumer yields at its next cycle boundary, and
 * the fast lane lands the branch and settles its ticket. The ticket stays queued meanwhile, so a fast lane that dies
 * leaves it to the plain train (never stranded). Classification runs in a private detached checkout of the ticket
 * head against main (`inTipWorktree`: never a shared gate slot); any failure there is `unclassified`: the ticket keeps
 * its lane.
 *
 * Only a docs plan takes the fast lane: the fast lane ignores ticket priority (consumers yield to its wait marker while
 * it holds the consumer flock through a whole merge-batch run), which is bounded only because a docs-only head's
 * merged-tree gate is the short docs plan. A head the gate plans as code is a `code` decision and rides the priority
 * line, so a queued critical ticket is never held behind its code gate.
 */
import { spawn, spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { assertNever, type ChildExit, childVerdict, closeExit } from './merge-infra-verdict.mts'
import { type GateLaneHint, gateLaneHintOfPlan } from './merge-train-lane-hint.mts'
import { resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { linkWorktreeDeps, WORKTREE_DEP_LINKS } from './link-worktree-deps.mts'
import {
  defaultScopeProbe,
  type ScopedSpawnSeams,
  spawnScopedChild,
} from './post-merge-review-spawn.mts'
import { gateLane, isDocsPlan } from './pre-enqueue-tree-check.mts'

type Env = NodeJS.ProcessEnv

const DAEMON = join(dirname(fileURLToPath(import.meta.url)), '..', 'merge-queue-daemon.mjs')

/**
 * The classifier's verdict on one ticket head. Only `docs-only` (a docs plan) takes the fast lane. A `code` head
 * carries the same plan's gate-lane hint (merge-train-lane-hint.mts; null when the plan was unavailable or
 * off-contract).
 */
export type DocsLaneDecision =
  | { readonly kind: 'docs-only' }
  | { readonly kind: 'code'; readonly gateLane: GateLaneHint | null }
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

/** Injected git: `{ ok, out }` (stdout trimmed); never throws on a non-zero exit. */
type TreeGit = (cwd: string, args: string[]) => { ok: boolean; out: string }

/** A crashed / unspawnable git is inconclusive, so `ok` is false (the classifier then reports `unclassified`). */
const git: TreeGit = (cwd, args) => {
  const r = spawnSync('git', args, { cwd, encoding: 'utf8' })
  const exit = r.error ? spawnErrorExit(r.error) : closeExit(r.status, r.signal, '')
  const v = childVerdict(exit, `git ${args[0] ?? ''}`, code => code === 0)
  return { ok: v.kind === 'conclusive' && v.value, out: String(r.stdout ?? '').trim() }
}

const spawnErrorExit = (err: Error): ChildExit => ({ kind: 'spawn_error', message: err.message })

/**
 * Runs `fn` on a private detached worktree of `tipSha` (dependency trees linked), then removes it. A failed
 * `worktree add` or a throw of `fn` is a `{ ok: false }` reason. Never throws.
 */
async function inTipWorktree<T extends { ok: true }>(
  input: { readonly repo: string; readonly tipSha: string },
  fn: (wt: string) => Promise<T>,
): Promise<T | { ok: false; reason: string }> {
  const { repo } = input
  const wt = mkdtempSync(join(resolveKovoTmpDir(), 'kovo-docs-lane-'))
  rmSync(wt, { recursive: true, force: true })
  try {
    const add = git(repo, ['worktree', 'add', '--quiet', '--detach', wt, input.tipSha])
    if (!add.ok) return { ok: false, reason: 'plan_worktree_failed' }
    linkWorktreeDeps(repo, wt, WORKTREE_DEP_LINKS)
    return await fn(wt)
  } catch (err) {
    const msg = String((err as Error).message ?? err).split('\n')[0]!
    return { ok: false, reason: `plan_failed:${msg.replace(/\s+/g, '_')}` }
  } finally {
    git(repo, ['worktree', 'remove', '--force', wt])
    rmSync(wt, { recursive: true, force: true })
  }
}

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
  const r = await inTipWorktree({ repo: input.repo, tipSha: input.head }, async wt => {
    const run = (cmd: string, args: string[], extra: Env) =>
      spawnSync(cmd, args, {
        cwd: wt,
        env: { ...input.env, ...extra },
        encoding: 'utf8',
        maxBuffer: 64 << 20,
      })
    return { ok: true as const, plan: gateLane(mainSha, run) }
  })
  if (!r.ok) return { kind: 'unclassified', reason: r.reason }
  if (isDocsPlan(r.plan)) return { kind: 'docs-only' }
  return { kind: 'code', gateLane: gateLaneHintOfPlan(r.plan) }
}

/**
 * Start `merge-queue-daemon.mjs --fast-lane <branch>` detached in its own `kovo-docs-lane-` scope
 * (post-merge-review-spawn.mts; its output appended to `<logDir>/docs-lane-*.log`). A failed start is printed and
 * leaves the ticket to the plain train.
 */
export function launchDocsLane(
  input: {
    readonly repo: string
    readonly branch: string
    /** The rolling train's push decision (merge-train-git-facts.mts `trainPush`): the fast lane pushes iff the train does. */
    readonly push: boolean
    readonly logDir: string
    readonly env: Env
  },
  { spawnChild = spawn, scopeProbe = defaultScopeProbe(input.env) }: ScopedSpawnSeams = {},
): DocsFastLane | null {
  const log = join(input.logDir, `docs-lane-${input.branch.replace(/[^\w.-]+/g, '_')}.log`)
  const say = (line: string) => void process.stderr.write(`merge-train-queue: ${line}\n`)
  const failed = (reason: string) => say(`DOCS_LANE_SPAWN_FAILED branch=${input.branch} ${reason}`)
  const args = [DAEMON, '--fast-lane', input.branch, '--repo', input.repo]
  const name = {
    unitPrefix: 'kovo-docs-lane',
    id: input.branch,
    unscopedTag: 'DOCS_LANE_UNSCOPED',
  }
  const r = spawnScopedChild(name, [...args, input.push ? '--push' : '--no-push'], {
    cwd: input.repo,
    env: input.env,
    output: { kind: 'append', logPath: log },
    detached: true,
    spawnChild,
    scopeProbe,
    say,
    onSpawnError: f => failed(f.reason),
  })
  if (r.kind === 'spawn_failed') {
    failed(r.reason)
    return null
  }
  return r.child.pid === undefined ? null : { pid: r.child.pid, log }
}

/**
 * One enqueue log line: `DOCS_LANE branch=<b> sha=<12> decision=<docs-only|code|unclassified>
 * [ reason=<r>][ gate_lane=<hint>][ fast_lane_pid=<pid> log=<f>]`.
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
  const fast = input.fastLane
    ? ` fast_lane_pid=${input.fastLane.pid} log=${input.fastLane.log}`
    : ''
  const sha = input.sha.slice(0, 12)
  return `DOCS_LANE branch=${input.branch} sha=${sha} decision=${d.kind}${reason}${hint}${fast}`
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
