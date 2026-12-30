/**
 * `$0` pre-dispatch `requires:` check for `--dag` job nodes (FIX-NO-COMMITS c).
 *
 * A DAG job may declare `requires: [{ "kind": "file", "path": "..." }, { "kind": "export", "file": "...", "name": "..." },
 * { "kind": "member", "file": "...", "container": "...", "name": "..." }]` — the `must_exist` rule shapes of
 * `cutover-manifest-check.mts` (same validator, same TypeScript-AST evaluator). Right before the node's worker launches,
 * `withRequiresPreflight` reads every required file from the git object store at the plan's exact resolved `baseSha`
 * (one `git cat-file --batch` round trip; the worktree is never consulted) and refuses the launch when a prerequisite
 * is missing: `PREFLIGHT_MISSING_PREREQ` names each missing file / export, and the node fails before any worker spend.
 * An unreadable base (git failure) fails closed the same way (`PREFLIGHT_UNREADABLE_BASE`), never launches.
 */
import { createRequire } from 'node:module'
import {
  type DeliverableFailure,
  formatDeliverableFailure,
  type MustExistRule,
  validateMustExistRules,
} from './cutover-manifest-check.mts'
import type { PoolOpPorts } from './pool-op.mts'

const require = createRequire(import.meta.url)

export const PREFLIGHT_MISSING_PREREQ = 'PREFLIGHT_MISSING_PREREQ'
export const PREFLIGHT_UNREADABLE_BASE = 'PREFLIGHT_UNREADABLE_BASE'
const REFUSAL_DETAIL = {
  missing: 'preflight-missing-prereq',
  unreadable: 'preflight-unreadable-base',
} as const
const CONTROL_CHAR = /[\u0000-\u001f\u007f]/

type UsageErrorCtor = new (message: string) => Error

export type RequiresPreflight =
  | { readonly kind: 'ok' }
  | { readonly kind: 'missing'; readonly failures: readonly DeliverableFailure[] }
  | { readonly kind: 'unreadable'; readonly message: string }

/** Validate a DAG job's `requires` -> the typed rules (non-empty `must_exist`-shaped array). */
export function parseRequires(
  raw: unknown,
  where: string,
  UsageError: UsageErrorCtor,
): readonly MustExistRule[] {
  if (!Array.isArray(raw) || raw.length === 0)
    throw new UsageError(
      `${where}: requires must be a non-empty array of file / export / member rules`,
    )
  const errors = validateMustExistRules(raw, 'requires')
  for (const [i, rule] of raw.entries()) {
    const values = rule && typeof rule === 'object' ? Object.values(rule) : []
    if (values.some(v => typeof v === 'string' && CONTROL_CHAR.test(v)))
      errors.push(`requires[${i}]: values must not contain control characters`)
  }
  if (errors.length) throw new UsageError(`${where}: ${errors.join('; ')}`)
  return raw as MustExistRule[]
}

const isFailure = (v: unknown): v is DeliverableFailure =>
  ['code', 'rule', 'detail'].every(
    k => typeof (v as Record<string, unknown> | null)?.[k] === 'string',
  )

function decodeRequires(v: unknown): RequiresPreflight | null {
  const r = (v ?? {}) as { kind?: unknown; failures?: unknown; message?: unknown }
  if (r.kind === 'ok') return { kind: 'ok' }
  if (r.kind === 'unreadable' && typeof r.message === 'string')
    return { kind: 'unreadable', message: r.message }
  return r.kind === 'missing' && Array.isArray(r.failures) && r.failures.every(isFailure)
    ? { kind: 'missing', failures: r.failures }
    : null
}

/**
 * Check every `requires` rule against commit `baseSha` of `repoRoot` (the worktree is never read). The rules are read
 * with a parser (deliverable-rules-op.mts): a host without one asks a pool node, and no answer is `unreadable`.
 */
export async function checkRequiresAtBase(
  rules: readonly MustExistRule[],
  { repoRoot, baseSha }: { repoRoot: string; baseSha: string },
  ports?: PoolOpPorts,
): Promise<RequiresPreflight> {
  // Loaded here: the pool transport has top-level awaits, and this module sits in `require`d graphs.
  const { runPoolOp } = await import('./pool-op.mts')
  const q = { kind: 'must_exist', sha: baseSha, rules } as const
  const r = runPoolOp<RequiresPreflight>(
    {
      label: 'requires-preflight',
      script: 'scripts/lib/deliverable-rules-op.mts',
      input: q,
      repo: repoRoot,
      tree: 'none',
      refs: [baseSha],
      waitForCapacity: true,
      here: () =>
        (
          require('./deliverable-rules-op.mts') as typeof import('./deliverable-rules-op.mts')
        ).requiresAtCommit(repoRoot, q),
      decode: decodeRequires,
    },
    ports,
  )
  return r.kind === 'answered'
    ? r.value
    : { kind: 'unreadable', message: `no verdict (infrastructure): ${r.reason}` }
}

/** One structured `[kovo-dispatch] PREFLIGHT_*` line naming every missing prerequisite. */
export function formatRequiresRefusal(
  id: string,
  baseSha: string,
  outcome: Exclude<RequiresPreflight, { kind: 'ok' }>,
): string {
  const at = `id=${id} base=${baseSha.slice(0, 12)}`
  switch (outcome.kind) {
    case 'missing':
      return (
        `[kovo-dispatch] ${PREFLIGHT_MISSING_PREREQ} ${at} missing=${outcome.failures.length} ` +
        outcome.failures.map(f => JSON.stringify(formatDeliverableFailure(f))).join(' ')
      )
    case 'unreadable':
      return `[kovo-dispatch] ${PREFLIGHT_UNREADABLE_BASE} ${at} message=${JSON.stringify(outcome.message)}`
  }
}

/** Thrown out of the node's `execute` so the launch never happens; `requiresRefusalResult` turns it into a row. */
class RequiresPreflightRefusal extends Error {
  readonly detail: (typeof REFUSAL_DETAIL)[keyof typeof REFUSAL_DETAIL]
  constructor(line: string, kind: keyof typeof REFUSAL_DETAIL) {
    super(line)
    this.detail = REFUSAL_DETAIL[kind]
  }
}

type PlanLike = { readonly repoRoot: string; readonly baseSha: string }
type Execute<P extends PlanLike, O, R> = (plan: P, opts: O) => Promise<R>

/**
 * Wrap a DAG node's `execute(plan, opts)` so every launch (first pass and timeout continuation) first checks the
 * node's `requires` against that plan's exact `baseSha`. A node without `requires` gets `execute` back unchanged.
 */
export function withRequiresPreflight<P extends PlanLike, O, R>(
  node: { readonly id: string; readonly requires?: readonly MustExistRule[] },
  execute: Execute<P, O, R>,
  say: (line: string) => void,
): Execute<P, O, R> {
  const rules = node.requires
  if (!rules) return execute
  return async (plan, opts) => {
    const outcome = await checkRequiresAtBase(rules, plan)
    if (outcome.kind === 'ok') return execute(plan, opts)
    const line = formatRequiresRefusal(node.id, plan.baseSha, outcome)
    say(line)
    throw new RequiresPreflightRefusal(line, outcome.kind)
  }
}

/** The failed-node result of a `withRequiresPreflight` refusal, or null for any other error (rethrow it). */
export function requiresRefusalResult(err: unknown): { exit: 1; detail: string } | null {
  return err instanceof RequiresPreflightRefusal ? { exit: 1, detail: err.detail } : null
}
