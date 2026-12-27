/**
 * Merge-gate selection as data (Test-10x PR-1C): what a gate's fast-test selection is, carried as ONE typed request
 * by the single-node gate and the sharded gate alike, never folded into the gate command string.
 *
 *   default      the gate's own selection (`worker-gate.sh --print-plan` on the merged tip);
 *   residual     a FAST_IMPACT_P0 closure (merge-batch-default-gate.mts) or a caller's own list: exactly these files.
 *                One node: `--shard 1/1 --shard-files-from <list>`; K nodes: the tip selection restricted to them
 *                (`requestSelection`), lane `residual`, so a PASS still owes the post-merge full sweep;
 *   select_base  incremental base-move re-gate (merge-batch-regate.mts): KOVO_GATE_SELECT_BASE_REF=<old base> in the
 *                plan env and in every shard's worker-gate env;
 *   full         KOVO_GATE_FULL=1 (a re-gate over a moved range touching gate tooling; a landing that
 *                waives and clears main-red.lock), plan and shards alike.
 */
import { assertNever } from './merge-infra-verdict.mts'
import type { GateSelection } from './remote-sharded-gate.mts'

export type ShardRequest =
  | { readonly kind: 'default' }
  | { readonly kind: 'residual'; readonly files: readonly string[] }
  | { readonly kind: 'select_base'; readonly selectBaseRef: string }
  | { readonly kind: 'full' }

export const DEFAULT_SHARD_REQUEST: ShardRequest = { kind: 'default' }
export const FULL_SHARD_REQUEST: ShardRequest = { kind: 'full' }

const SAFE_REF_RE = /^[0-9A-Za-z][0-9A-Za-z._/-]*$/

/** A JS caller's request (merge-batch.mjs): refused when off-contract, never defaulted. */
export function isShardRequest(v: unknown): v is ShardRequest {
  const o = (v ?? null) as Record<string, unknown> | null
  if (o === null || typeof o !== 'object') return false
  switch (o.kind) {
    case 'default':
    case 'full':
      return true
    case 'residual':
      return Array.isArray(o.files) && o.files.every(f => typeof f === 'string')
    case 'select_base':
      return typeof o.selectBaseRef === 'string' && SAFE_REF_RE.test(o.selectBaseRef)
    default:
      return false
  }
}

/** The worker-gate env the request sets (plan and every shard / single-node gate). */
export function shardRequestEnv(r: ShardRequest): Readonly<Record<string, string>> {
  switch (r.kind) {
    case 'select_base':
      return { KOVO_GATE_SELECT_BASE_REF: r.selectBaseRef }
    case 'full':
      return { KOVO_GATE_FULL: '1' }
    case 'default':
    case 'residual':
      return {}
    default:
      return assertNever(r)
  }
}

/** `export K='V'; ` per request env var: prefixes any gate command (simple or compound). */
export function shardRequestExports(r: ShardRequest): string {
  const q = (v: string) => `'${v.replace(/'/g, `'\\''`)}'`
  return Object.entries(shardRequestEnv(r))
    .map(([k, v]) => `export ${k}=${q(v)}; `)
    .join('')
}

/**
 * The selection a sharded gate covers: the tip's own, or (residual) that selection restricted to the residual files.
 * A residual file outside the tip selection, or listed twice, cannot be proven covered by the plan: the single-node
 * gate runs the residual list instead (`fallback`), never a silently narrower shard set.
 */
export function requestSelection(sel: GateSelection, r: ShardRequest): GateSelection {
  if (r.kind !== 'residual' || sel.kind === 'fallback') return sel
  const keep = new Set(r.files)
  if (keep.size !== r.files.length)
    return { kind: 'fallback', reason: 'residual lists a test file twice' }
  const selected = new Set(sel.files)
  const outside = r.files.filter(f => !selected.has(f))
  if (outside.length > 0) {
    const why = `${outside.length} residual file(s) outside the tip's ${sel.lane} selection (${outside[0]})`
    return { kind: 'fallback', reason: why }
  }
  return {
    kind: 'selected',
    lane: 'residual',
    reason: `${r.files.length} residual of ${sel.lane} ${sel.files.length}: ${sel.reason}`,
    files: sel.files.filter(f => keep.has(f)),
    total: sel.total,
    buildConsumers: (sel.buildConsumers ?? []).filter(f => keep.has(f)),
  }
}

/** A shard plan's exact-cover fault against the selection it must cover (null: every file exactly once). */
export function planCoverFault(
  verify: (
    all: readonly string[],
    shards: readonly (readonly string[])[],
  ) => {
    readonly ok: boolean
    readonly missing: readonly string[]
    readonly duplicated: readonly string[]
    readonly extraneous: readonly string[]
  },
  selected: readonly string[],
  plan: {
    readonly lists: Record<string, readonly string[]>
    readonly batches: readonly (readonly string[])[]
  },
): string | null {
  const c = verify(selected, [...Object.values(plan.lists), ...plan.batches])
  if (c.ok) return null
  const why = `missing=${c.missing.length}, duplicated=${c.duplicated.length}, extraneous=${c.extraneous.length}`
  return `shard plan is not an exact disjoint cover (${why})`
}

/** A gate's request once its FAST_IMPACT_P0 closure is known (null: none, `asked` stands). */
export function withResidual(asked: ShardRequest, files: readonly string[] | null): ShardRequest {
  return files ? { kind: 'residual', files } : asked
}
