/**
 * Run-scoped contract checks. The ambient scope lives in one `AsyncLocalStorage` under a process-wide symbol, because a
 * server process loads this module twice (see `core/js/module-copy-brand.ts`). It installs no async hook, which proof
 * realms refuse to run under.
 *
 * Where the ambient scope is wrong or lost:
 *   - a pool or timer shared by several runs starts its background work in {@link withoutContractScope} and passes the
 *     owning run's scope to each check;
 *   - an event callback a library fires from its own context (Playwright) is wrapped by {@link bindContractSnapshot};
 *   - a worker thread opens a `worker` scope, and its parent feeds each message to {@link recordRelayedViolation}.
 */
import { AsyncLocalStorage } from 'node:async_hooks'
import type { RunFolder } from '../../../shared/brands.ts'
import { assertNever } from '../../../shared/run-status.ts'
import {
  ContractViolationError,
  defineContract,
  parseViolation,
  violationOf,
  type Contract,
  type ContractId,
  type ContractKind,
  type ContractViolation,
} from './contract.ts'
import { ContractLedger, type ContractOutlet, type ContractTrip } from './ledger.ts'
import type { ContractFacts } from './redact.ts'
import { formatTripLine, type TripAuth } from './trip-line.ts'

export type ContractMode =
  /** Tests and simulation: `assertClean` fails on every trip but the listed diagnostics. */
  | { readonly kind: 'enforce'; readonly expectDiagnostics: readonly ContractId[] }
  /** A real run: `assertClean` tolerates diagnostics. */
  | {
      readonly kind: 'live'
      readonly runId: RunFolder
      readonly auth: TripAuth
      /** Persists one trip (every severity). */
      readonly persist: (violation: ContractViolation) => void
      /** Writes one trip line (`soundness` and `hard_abort` only) to stderr; the line has no newline. */
      readonly writeTripLine: (line: string) => void
    }
  /** A worker thread: every trip is posted to the parent through `parentPort`. */
  | { readonly kind: 'worker'; readonly port: { postMessage(message: unknown): void } }

export interface ContractScope {
  readonly record: (violation: ContractViolation) => void
  readonly trips: () => readonly ContractTrip[]
  readonly assertClean: () => void
}

const RELAY_KEY = 'kovoContractViolation'

function outletsOf(mode: ContractMode): readonly ContractOutlet[] {
  switch (mode.kind) {
    case 'enforce':
      return []
    case 'live':
      return [
        { name: 'persist', emit: mode.persist },
        {
          name: 'trip_line',
          emit: violation => {
            if (violation.severity === 'diagnostic') return
            mode.writeTripLine(formatTripLine(mode.runId, mode.auth, violation))
          },
        },
      ]
    case 'worker':
      return [
        { name: 'relay', emit: violation => mode.port.postMessage({ [RELAY_KEY]: violation }) },
      ]
    default:
      return assertNever(mode, 'contract mode')
  }
}

/** A fresh scope. It exposes neither the mode nor the trip nonce. */
export function createContractScope(mode: ContractMode): ContractScope {
  const ledger = new ContractLedger(outletsOf(mode))
  const tolerated = ({ id, severity }: ContractViolation): boolean =>
    severity === 'diagnostic' && (mode.kind !== 'enforce' || mode.expectDiagnostics.includes(id))
  return Object.freeze({
    record: (violation: ContractViolation) => ledger.record(violation),
    trips: () => ledger.trips(),
    assertClean: () => ledger.assertClean(tolerated),
  })
}

const SCOPE_STORE = Symbol.for('kovo.contractScope')

function scopeStore(): AsyncLocalStorage<ContractScope | null> {
  const g = globalThis as Record<symbol, AsyncLocalStorage<ContractScope | null> | undefined>
  return (g[SCOPE_STORE] ??= new AsyncLocalStorage<ContractScope | null>())
}

export function withContractScope<T>(scope: ContractScope, run: () => T): T {
  return scopeStore().run(scope, run)
}

/** Run `run` with no ambient scope, so shared background work never reports into the run that happened to start it. */
export function withoutContractScope<T>(run: () => T): T {
  return scopeStore().run(null, run)
}

export function currentContractScope(): ContractScope | null {
  return scopeStore().getStore() ?? null
}

/** `callback` bound to the async context of this call (every `AsyncLocalStorage`, not only the contract scope). */
export function bindContractSnapshot<A extends unknown[], R>(
  callback: (...args: A) => R,
): (...args: A) => R {
  const inContext = AsyncLocalStorage.snapshot()
  return (...args) => inContext(callback, ...args)
}

function report(violation: ContractViolation, scope: ContractScope | null): void {
  if (scope) scope.record(violation)
  else console.warn(JSON.stringify({ event: 'contract.unscoped', ...violation }))
}

function check(
  contract: Contract,
  kind: ContractKind,
  cond: boolean,
  facts: ContractFacts,
  scope: ContractScope | null,
): boolean {
  if (cond) return true
  const violation = violationOf(contract, kind, facts)
  report(violation, scope)
  if (contract.severity !== 'diagnostic') throw new ContractViolationError(violation)
  return false
}

/*
 * Each check returns `cond`: a false `diagnostic` returns, so its caller still needs its own refusal. An explicit
 * `scope` wins over the ambient one; `null` means "no scope" and never falls back to the ambient one.
 */

/** What the caller owes on entry. */
export function pre(
  contract: Contract,
  cond: boolean,
  facts: ContractFacts,
  scope: ContractScope | null = currentContractScope(),
): boolean {
  return check(contract, 'pre', cond, facts, scope)
}

/** What this code owes on exit. */
export function post(
  contract: Contract,
  cond: boolean,
  facts: ContractFacts,
  scope: ContractScope | null = currentContractScope(),
): boolean {
  return check(contract, 'post', cond, facts, scope)
}

/** What holds at every step in between. */
export function invariant(
  contract: Contract,
  cond: boolean,
  facts: ContractFacts,
  scope: ContractScope | null = currentContractScope(),
): boolean {
  return check(contract, 'invariant', cond, facts, scope)
}

/** A branch host code cannot reach; a `diagnostic` contract cannot express that. */
export function unreachable(
  contract: Contract<'soundness' | 'hard_abort'>,
  facts: ContractFacts,
  scope: ContractScope | null = currentContractScope(),
): never {
  check(contract, 'unreachable', false, facts, scope)
  throw new Error('a diagnostic contract cannot mark a branch unreachable')
}

const RELAY_WELL_FORMED = defineContract('core.contracts.relay_well_formed', 'hard_abort')

/**
 * Record a worker's relayed violation into `scope` (`null`: logged as unscoped); `null` when `message` is not one. It never throws (it runs inside a
 * `message` listener), so the caller must fail the worker's task on a returned `soundness` or `hard_abort` violation.
 * A malformed relay is itself recorded as a violation.
 */
export function recordRelayedViolation(
  message: unknown,
  scope: ContractScope | null,
): ContractViolation | null {
  if (typeof message !== 'object' || message === null || !(RELAY_KEY in message)) return null
  const violation =
    parseViolation(message[RELAY_KEY]) ?? violationOf(RELAY_WELL_FORMED, 'invariant', {})
  report(violation, scope)
  return violation
}
