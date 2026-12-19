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
import { spawnSync } from 'node:child_process'
import {
  type DeliverableFailure,
  evaluateMustExist,
  formatDeliverableFailure,
  type MustExistRule,
  type SourceSnapshot,
  validateMustExistRules,
} from './cutover-manifest-check.mts'

export const PREFLIGHT_MISSING_PREREQ = 'PREFLIGHT_MISSING_PREREQ'
export const PREFLIGHT_UNREADABLE_BASE = 'PREFLIGHT_UNREADABLE_BASE'
const REFUSAL_DETAIL = {
  missing: 'preflight-missing-prereq',
  unreadable: 'preflight-unreadable-base',
} as const
// kovo-cap: physical: `git cat-file --batch` stdout buffer for the required files at one SHA.
const GIT_BLOB_BUFFER_BYTES = 256 << 20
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

/** Regular-file texts of `paths` at commit `sha`, read in ONE `git cat-file --batch` round trip. */
function gitCommitSnapshot(
  repoRoot: string,
  sha: string,
  paths: readonly string[],
): SourceSnapshot {
  const files = new Map<string, string>()
  const wanted = [...new Set(paths)]
  if (wanted.length > 0) {
    const verify = spawnSync('git', [
      '-C',
      repoRoot,
      'rev-parse',
      '--verify',
      '--quiet',
      `${sha}^{commit}`,
    ])
    if (verify.status !== 0) throw new Error(`base ${sha} is not a commit in ${repoRoot}`)
    const specs = wanted.map(path => `${sha}:${path}`)
    const r = spawnSync('git', ['-C', repoRoot, 'cat-file', '--batch'], {
      input: `${specs.join('\n')}\n`,
      maxBuffer: GIT_BLOB_BUFFER_BYTES,
    })
    if (r.status !== 0) {
      const detail = r.error?.message ?? r.stderr.toString('utf8').trim()
      throw new Error(`git cat-file --batch failed in ${repoRoot}: ${detail}`)
    }
    const buf = r.stdout
    let at = 0
    for (const [i, spec] of specs.entries()) {
      const eol = buf.indexOf(0x0a, at)
      if (eol < 0) throw new Error(`git cat-file --batch: truncated output at ${spec}`)
      const header = buf.toString('utf8', at, eol)
      at = eol + 1
      if (header === `${spec} missing` || header === `${spec} ambiguous`) continue
      const [, type, sizeText] = header.split(' ')
      const size = Number(sizeText)
      if (!type || !Number.isSafeInteger(size) || size < 0 || at + size > buf.length)
        throw new Error(`git cat-file --batch: unexpected header "${header}" for ${spec}`)
      if (type === 'blob') files.set(wanted[i]!, buf.toString('utf8', at, at + size))
      at += size + 1
    }
  }
  return { hasFile: path => files.has(path), readFile: path => files.get(path) ?? null }
}

/** Check every `requires` rule against commit `baseSha` of `repoRoot` (the worktree is never read). */
export async function checkRequiresAtBase(
  rules: readonly MustExistRule[],
  { repoRoot, baseSha }: { repoRoot: string; baseSha: string },
): Promise<RequiresPreflight> {
  let snapshot: SourceSnapshot
  try {
    snapshot = gitCommitSnapshot(
      repoRoot,
      baseSha,
      rules.map(r => (r.kind === 'file' ? r.path : r.file)),
    )
  } catch (err) {
    return { kind: 'unreadable', message: err instanceof Error ? err.message : String(err) }
  }
  const failures = await evaluateMustExist(rules, snapshot)
  return failures.length ? { kind: 'missing', failures } : { kind: 'ok' }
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
