/**
 * A sub-worker's throw as typed facts: every unwrapped cause for its report, and whether it retires that worker alone or
 * fails the run (edge `C43-E7`, `swarm-worker-loop.ts`).
 */
import { ContractViolationError } from '../../core/contracts/index.ts'
import { ProviderFailureError } from '../../runtime/llm/provider-core-errors.ts'
import { workerSandboxStartupFailureOf } from '../../runtime/sandbox/worker-sandbox-startup-error.ts'
import { isolatableOutageStatus } from '../live-turn-exhaustion.ts'
import { errorSummary } from './run-artifacts.ts'
import { sandboxDeadShellOf } from './shell-health.ts'
import { isPromptTooLarge } from './swarm-llm-types.ts'

/** One unwrapped cause of a failure: typed fields, then its verbatim message. */
export interface FailureCause {
  readonly name: string
  readonly code: string | null
  readonly status: number | null
  readonly message: string
}

/** The failures an `AggregateError` bundles (recursively); any other value is its own single leaf. */
export function aggregateLeaves(err: unknown, seen: Set<unknown> = new Set()): unknown[] {
  if (seen.has(err)) return []
  seen.add(err)
  if (!(err instanceof AggregateError) || err.errors.length === 0) return [err]
  return err.errors.flatMap(e => aggregateLeaves(e, seen))
}

function causeOf(e: unknown): FailureCause {
  if (typeof e !== 'object' || e === null)
    return { name: typeof e, code: null, status: null, message: String(e) }
  const f = e as {
    name?: unknown
    message?: unknown
    code?: unknown
    status?: unknown
    statusCode?: unknown
  }
  const code = typeof f.code === 'string' || typeof f.code === 'number' ? String(f.code) : null
  const status = [f.status, f.statusCode].find((v): v is number => typeof v === 'number') ?? null
  const name = typeof f.name === 'string' && f.name.length > 0 ? f.name : 'Error'
  return { name, code, status, message: typeof f.message === 'string' ? f.message : String(e) }
}

/**
 * Every cause of `err`, unwrapped: `AggregateError.errors[]` recursively, then each error's `cause` chain (cycle-safe:
 * every object is visited once). A bare `AggregateError` with an empty message never erases its children.
 */
export function failureCausesOf(err: unknown): FailureCause[] {
  const seen = new Set<unknown>()
  const out: FailureCause[] = []
  const visit = (e: unknown): void => {
    for (const leaf of aggregateLeaves(e, seen)) {
      out.push(causeOf(leaf))
      const cause =
        typeof leaf === 'object' && leaf !== null ? (leaf as { cause?: unknown }).cause : undefined
      if (cause !== undefined && !seen.has(cause)) visit(cause)
    }
  }
  visit(err)
  return out
}

/** `Name[code] (status N): message` (empty parts omitted). */
function renderFailureCause(c: FailureCause): string {
  const code = c.code !== null ? `[${c.code}]` : ''
  const status = c.status !== null ? ` (status ${c.status})` : ''
  return `${c.name}${code}${status}${c.message.length > 0 ? `: ${c.message}` : ''}`
}

/** A failure rendered with every unwrapped cause (an `AggregateError` keeps its own head before its children). */
export function describeFailure(err: unknown): string {
  const causes = failureCausesOf(err).map(renderFailureCause).join('; ')
  return err instanceof AggregateError && err.errors.length > 0
    ? `${errorSummary(err)} [${causes}]`
    : causes
}

/** How a child throw settles: retired alone (outage / unexpected), or the run's shared provider is unusable. */
export type ChildFailureDisposition =
  | { readonly kind: 'provider_outage'; readonly status: number }
  | { readonly kind: 'unexpected' }
  | { readonly kind: 'isolated_sandbox' }
  | { readonly kind: 'fatal_provider' }
  | { readonly kind: 'fatal_contract' }
  | { readonly kind: 'fatal_sandbox' }

/**
 * Typed fields only: a dead run sandbox (never started, or shells dead run-wide: `shell-health.ts`) and any non-isolatable
 * typed provider leaf fail the run; every other child throw is isolated. A context overflow or a request over Kovo's size
 * limit says nothing about the shared provider (only this child's prompt was too large), so it is no provider leaf: a 401
 * bundled with it still fails the run.
 */
export function childFailureDisposition(err: unknown): ChildFailureDisposition {
  if (err instanceof ContractViolationError) return { kind: 'fatal_contract' }
  if (workerSandboxStartupFailureOf(err) !== null) return { kind: 'fatal_sandbox' }
  const dead = sandboxDeadShellOf(err)
  if (dead !== null) return { kind: dead.scope === 'run' ? 'fatal_sandbox' : 'isolated_sandbox' }
  const leaves = aggregateLeaves(err)
  const provider = leaves.filter(l => l instanceof ProviderFailureError && !isPromptTooLarge(l))
  const statuses = provider.map(isolatableOutageStatus)
  if (statuses.some(s => s === null)) return { kind: 'fatal_provider' }
  const status = statuses[0]
  if (status !== null && status !== undefined && provider.length === leaves.length)
    return { kind: 'provider_outage', status }
  return { kind: 'unexpected' }
}
