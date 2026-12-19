/**
 * One merge-gate tip plan per (base, tip) (C11). A merge gate used to plan its tip twice:
 *   - the tree-attestation lookup (`requiredGateTests`: lane + required fast tests, `worker-gate.sh --print-plan`);
 *   - the sharded gate (`selectInTipWorktree`: lane + runnable inventory selection + build consumers).
 * `TipPlans` computes each of them AT MOST once per exact key (repo, base ref, base SHA, tip SHA), lazily, and plans
 * both in ONE place per key (remote-sharded-gate `tipExecutor`):
 *   - `local`: one shared detached tip worktree on this host;
 *   - `pool` (the registry parks `local`): ONE pool-node trip running this module's `tip-plans` CLI, which plans both
 *     halves in that node's tip checkout exactly as the shared local worktree does (same env, same plan content).
 *     A failed trip keeps today's per-call selection path (its capacity deferral to shard 1's node included);
 *   - `unplaced`: each plan's own per-call path (its own miss reason).
 * It also keeps the selection the sharded gate ran, so a green sharded PASS can name its exact suites
 * (`shardedSuites`, merge-gate-pass-receipt.mts).
 *
 * Keys are exact: a moved base or another tip is another key and is never reused. An entry lives only while some
 * gate call holds it (`open` ... `close`, or the one plan asked outside any open call). The last release awaits its
 * plans, then removes its worktree, so nothing outlives the gates that planned it. Only `default` / `residual` shard
 * requests share a selection, because their plan env is identical. A re-gate's `select_base` / `full` request plans
 * on its own path, because its env differs.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, realpathSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { linkWorktreeDeps, WORKTREE_DEP_LINKS } from './link-worktree-deps.mts'
import { assertNever } from './merge-infra-verdict.mts'
import { requestSelection, type ShardRequest } from './merge-batch-shard-request.mts'
import { observeShardedGate } from './merge-train-speculative.mts'
import {
  planInTip,
  requiredGateTests,
  requiredOf,
  runInCheckout,
  SHA_RE,
  short,
  slug,
  type GateLane,
  type RequiredGateTests,
  type TipInput,
} from './pre-enqueue-tree-attestation.mts'
import {
  defaultShardedGateDeps,
  emitTipPlan,
  gateSelectionOf,
  planOnPoolTip,
  runShardedRemoteGate,
  selectInTip,
  selectInTipWorktree,
  tipExecutor,
  type GateSelection,
  type PoolTipRun,
  type PoolTipPlan,
  type ShardedGateRequest,
  type TipExecutor,
  type TipSelection,
} from './remote-sharded-gate.mts'

/** The exact identity of one tip plan. */
export type TipPlanAt = Pick<ShardedGateRequest, 'repo' | 'baseSha' | 'tipSha' | 'baseRef'>
/** The suites a green sharded gate ran: its served selection, as a receipt lane (`scoped` = graph / scripts-only). */
export interface ShardedSuites {
  readonly lane: GateLane
  readonly files: readonly string[]
}
type Checkout = { ok: true; wt: string; dispose(): void } | { ok: false; reason: string }
/** Both halves of one (base, tip) planned in one pool-node trip, or why that trip gave no answer. */
export type PoolPlans =
  | {
      readonly kind: 'planned'
      readonly required: RequiredGateTests
      readonly selection: GateSelection
    }
  | { readonly kind: 'failed'; readonly reason: string }
/** Where an entry plans: `wt` = the shared local checkout, null = the plan's own per-call path. */
export interface TipPlanSources {
  /** Where every plan of a new entry runs (`local` checkout / one `pool` trip / `unplaced` per-call misses). */
  executor(): TipExecutor
  checkout(at: TipPlanAt): Checkout
  /** `pool`: ONE node trip planning both halves of `at` (this module's `tip-plans` CLI). */
  poolPlans(at: TipPlanAt): Promise<PoolPlans>
  required(input: TipInput, wt: string | null): Promise<RequiredGateTests>
  selection(req: ShardedGateRequest, wt: string | null): Promise<TipSelection>
}
export interface TipPlans {
  /** Hold the (base, tip) plan for one gate call; `close()` releases it (the last release removes its checkout). */
  open(at: TipPlanAt): { close(): Promise<void> }
  /** The tree-attestation plan (`resolveAttestedGate` `plan`). */
  required(input: TipInput): Promise<RequiredGateTests>
  /** The sharded gate's selection (`ShardedGateDeps.selectFiles`). */
  selection(req: ShardedGateRequest): Promise<TipSelection>
  /** The exact suites a sharded gate of `at` under `request` ran; null when not provably known. */
  shardedSuites(at: TipPlanAt, request: ShardRequest): Promise<ShardedSuites | null>
}
interface Entry {
  holds: number
  readonly where: TipExecutor
  checkout: Checkout | null
  pool: Promise<PoolPlans> | null
  required: Promise<RequiredGateTests> | null
  selection: Promise<TipSelection> | null
}

const keyOf = (at: TipPlanAt): string =>
  JSON.stringify([at.repo, at.baseRef, at.baseSha, at.tipSha])
/** Requests whose plan env is the default one (merge-batch-shard-request.mts `shardRequestEnv` = {}). */
const sharesPlan = (r: ShardRequest): boolean => r.kind === 'default' || r.kind === 'residual'

/** Run one gate call holding the (base, tip) plan; released when `run` settles (resolve or throw). */
export async function withTipPlan<T>(
  plans: TipPlans,
  at: TipPlanAt,
  run: () => Promise<T>,
): Promise<T> {
  const plan = plans.open(at)
  try {
    return await run()
  } finally {
    await plan.close()
  }
}

export function createTipPlans(sources: TipPlanSources = defaultTipPlanSources()): TipPlans {
  const entries = new Map<string, Entry>()
  const hold = (at: TipPlanAt): { key: string; e: Entry } => {
    const key = keyOf(at)
    let e = entries.get(key)
    if (!e) {
      e = {
        holds: 0,
        where: sources.executor(),
        checkout: null,
        pool: null,
        required: null,
        selection: null,
      }
      entries.set(key, e)
    }
    e.holds += 1
    return { key, e }
  }
  const release = async (key: string, e: Entry): Promise<void> => {
    e.holds -= 1
    if (e.holds > 0) return
    if (entries.get(key) === e) entries.delete(key)
    await Promise.allSettled([e.required, e.selection])
    if (e.checkout?.ok) e.checkout.dispose()
  }
  const within = async <T,>(at: TipPlanAt, fn: (e: Entry) => Promise<T>): Promise<T> => {
    const { key, e } = hold(at)
    try {
      return await fn(e)
    } finally {
      await release(key, e)
    }
  }
  const checkoutOf = (e: Entry, at: TipPlanAt): Checkout => (e.checkout ??= sources.checkout(at))
  const poolOf = (e: Entry, at: TipPlanAt): Promise<PoolPlans> => (e.pool ??= sources.poolPlans(at))
  return {
    open: at => {
      const { key, e } = hold(at)
      let closed = false
      return {
        close: async () => {
          if (closed) return
          closed = true
          await release(key, e)
        },
      }
    },
    required: input =>
      within(input, e => {
        e.required ??= (async (): Promise<RequiredGateTests> => {
          switch (e.where.kind) {
            case 'local': {
              const c = checkoutOf(e, input)
              return c.ok
                ? sources.required(input, c.wt)
                : { ok: false, reason: 'plan_worktree_failed' }
            }
            case 'pool': {
              const p = await poolOf(e, input)
              return p.kind === 'planned'
                ? p.required
                : { ok: false, reason: `pool_plan_failed:${slug(p.reason)}` }
            }
            case 'unplaced':
              return sources.required(input, null)
            default:
              return assertNever(e.where)
          }
        })()
        return e.required
      }),
    selection: req => {
      if (!sharesPlan(req.shardRequest)) return sources.selection(req, null)
      return within(req, e => {
        e.selection ??= (async (): Promise<TipSelection> => {
          switch (e.where.kind) {
            case 'local': {
              const c = checkoutOf(e, req)
              if (!c.ok) return { kind: 'fallback', reason: `plan worktree failed: ${c.reason}` }
              return sources.selection(req, c.wt)
            }
            case 'pool': {
              // A failed trip plans on today's per-call path (a capacity miss defers to shard 1's node).
              const p = await poolOf(e, req)
              return p.kind === 'planned' ? p.selection : sources.selection(req, null)
            }
            case 'unplaced':
              return sources.selection(req, null)
            default:
              return assertNever(e.where)
          }
        })()
        return e.selection
      })
    },
    shardedSuites: async (at, request) => {
      const planned = sharesPlan(request) ? entries.get(keyOf(at))?.selection : null
      if (!planned) return null
      const tip = await planned
      // A deferred plan's selection is the one shard 1's node planned (none yet: not provably known).
      const ran = tip.kind === 'deferred' ? await tip.planned() : tip
      if (!ran) return null
      const sel = requestSelection(ran, request)
      if (sel.kind !== 'selected') return null
      switch (sel.lane) {
        case 'full':
          return { lane: 'full', files: sel.files }
        case 'graph':
        case 'scripts-only':
          return { lane: 'scoped', files: sel.files }
        case 'residual':
          return null // a residual run is a subset of the lane: the attested receipts already cover the rest
        default:
          return assertNever(sel.lane)
      }
    },
  }
}

type PlanOnPool = (o: Omit<PoolTipRun, 'logPath' | 'timeoutMs'>) => Promise<PoolTipPlan>

/**
 * Production sources: `tipExecutor` placement, one detached `git worktree` per local entry, one `tip-plans` pool
 * trip per pool entry (`planOnPool` = remote-sharded-gate `planOnPoolTip`).
 */
export function defaultTipPlanSources(planOnPool: PlanOnPool = planOnPoolTip): TipPlanSources {
  return {
    executor: () => tipExecutor(),
    checkout: at => {
      const wt = mkdtempSync(join(resolveKovoTmpDir(), 'kovo-tip-plan-'))
      rmSync(wt, { recursive: true, force: true })
      const dispose = () => {
        spawnSync('git', ['-C', at.repo, 'worktree', 'remove', '--force', wt], { encoding: 'utf8' })
        rmSync(wt, { recursive: true, force: true })
      }
      const add = spawnSync(
        'git',
        ['-C', at.repo, 'worktree', 'add', '--quiet', '--detach', wt, at.tipSha],
        {
          encoding: 'utf8',
        },
      )
      try {
        if (add.status !== 0)
          throw new Error(String(add.stderr || add.error || 'git worktree add failed'))
        linkWorktreeDeps(at.repo, wt, WORKTREE_DEP_LINKS)
      } catch (err) {
        dispose()
        return { ok: false, reason: slug(String((err as Error).message ?? err).trim()) }
      }
      return { ok: true, wt, dispose }
    },
    poolPlans: async at => {
      if (!SHA_RE.test(at.tipSha)) return { kind: 'failed', reason: 'plan_tip_sha_invalid' }
      const { repo, tipSha, baseSha, baseRef } = at
      const cmd = `KOVO_MERGE_BATCH_TIP=${tipSha} node ${TIP_PLANS_CLI} tip-plans`
      const label = `tip plans ${short(tipSha)}`
      const p = await planOnPool({ repo, tipSha, baseSha, baseRef, cmd, label })
      if (p.kind === 'failed') return { kind: 'failed', reason: p.reason }
      process.stderr.write(
        `merge-batch: ${label} (attestation + gate selection) ran on pool node ${p.node}\n`,
      )
      return poolPlansOf(p.value)
    },
    required: (input, wt) => (wt ? requiredInCheckout(input, wt) : requiredGateTests(input)),
    selection: (req, wt) => (wt ? selectInTip(wt, req) : selectInTipWorktree(req)),
  }
}

/** The tip-relative path of this module (its `tip-plans` CLI runs from a pool node's tip checkout). */
const TIP_PLANS_CLI = 'scripts/lib/merge-tip-plan.mts'

/** A node's `tip-plans` answer; each off-contract half is its own miss (`requiredOf` / `gateSelectionOf`). */
function poolPlansOf(v: unknown): PoolPlans {
  const o = (v ?? {}) as Partial<Record<'required' | 'selection', unknown>>
  return {
    kind: 'planned',
    required: requiredOf(o.required),
    selection: gateSelectionOf(o.selection),
  }
}

/** The tree-attestation plan of tip checkout `wt` under the merge gate's env. Never throws. */
async function requiredInCheckout(
  at: Pick<TipPlanAt, 'baseSha' | 'baseRef' | 'tipSha'>,
  wt: string,
): Promise<RequiredGateTests> {
  const env = {
    ...process.env,
    KOVO_CONTRACT_BASE: at.baseSha,
    KOVO_GATE_BASE_REF: at.baseSha,
    KOVO_MERGE_STREAM_BASE: at.baseRef,
    KOVO_MERGE_BATCH_TIP: at.tipSha,
  }
  try {
    return await planInTip(runInCheckout(wt, env))
  } catch (err) {
    return { ok: false, reason: `plan_failed:${slug(String((err as Error).message ?? err))}` }
  }
}

/** merge-batch's sharded gate + the tip plans its default gate shares with it (one plan per (base, tip)). */
export function plannedShardedGate() {
  const tipPlans = createTipPlans()
  const shardedGate = observeShardedGate(runShardedRemoteGate, () => ({
    ...defaultShardedGateDeps(),
    selectFiles: tipPlans.selection,
  }))
  return { tipPlans, shardedGate }
}

/**
 * `node scripts/lib/merge-tip-plan.mts tip-plans`: both plans of this tip checkout, as the shared local worktree
 * plans them, under `pool-scheduler.mjs remote-gate`'s exported base / stream refs (`poolPlans` reads the answer).
 */
async function cli(argv: readonly string[]): Promise<void> {
  if (argv[0] !== 'tip-plans' || argv.length !== 1)
    throw new Error('usage: merge-tip-plan.mts tip-plans')
  const env = process.env
  const baseSha = env.KOVO_CONTRACT_BASE?.trim()
  const baseRef = env.KOVO_MERGE_STREAM_BASE?.trim()
  const tipSha = env.KOVO_MERGE_BATCH_TIP?.trim()
  if (!baseSha || !baseRef || !tipSha)
    throw new Error(
      'tip-plans: KOVO_CONTRACT_BASE, KOVO_MERGE_STREAM_BASE and KOVO_MERGE_BATCH_TIP are required',
    )
  const at = { baseSha, baseRef, tipSha }
  const wt = process.cwd()
  const required = await requiredInCheckout(at, wt)
  const selection = await selectInTip(wt, { ...at, shardRequest: { kind: 'default' } }).catch(
    (err: unknown): GateSelection => ({
      kind: 'fallback',
      reason: `gate plan failed: ${slug(String((err as Error)?.message ?? err))}`,
    }),
  )
  emitTipPlan({ required, selection })
}

const entry = process.argv[1]
if (entry && existsSync(entry) && import.meta.url === pathToFileURL(realpathSync(entry)).href) {
  cli(process.argv.slice(2)).catch((err: unknown) => {
    process.stderr.write(`merge-tip-plan: ${(err as Error)?.message ?? err}\n`)
    process.exitCode = 2
  })
}
