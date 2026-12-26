/**
 * Runtime contract declarations: a static id, one of three severities, and the violation they produce.
 *
 *   - `soundness`: a breach could make a verdict wrong. Always recorded, then thrown.
 *   - `hard_abort`: a host state the host's own code makes impossible. Recorded, then thrown; its trip line lets the
 *     supervisor abort the run at once. Never declare it for anything a target can cause.
 *   - `diagnostic`: target-coupled or merely suspicious. Recorded only; it never throws and never aborts a run.
 *
 * Never import `core/contracts` from a file in `scripts/kernel-manifest.json` or from `src/server/protocol/**`.
 */
import { brandAcrossModuleCopies } from '../js/module-copy-brand.ts'
import { renderFacts, sanitizeFacts, type ContractFacts } from './redact.ts'

// @syntactic-regex: lexer `ContractId` — shape only; the `ContractLayer` type closes the layer prefix
const isIdShaped = (raw: string) => /^[a-z]+\.[a-z0-9_]+\.[a-z0-9_]+$/.test(raw)

/** Layer prefixes of `scripts/layer-map.json` that may declare contracts (`protocol` stays pure under `core`). */
export type ContractLayer =
  | 'core'
  | 'boundary'
  | 'discovery'
  | 'runtime'
  | 'verify'
  | 'engine'
  | 'orchestration'

export type ContractSeverity = 'soundness' | 'hard_abort' | 'diagnostic'
export type ContractKind = 'pre' | 'post' | 'invariant' | 'unreachable'

/** `<layer>.<subject>.<rule>`; minted only by {@link defineContract} and {@link parseViolation}. */
export type ContractId = `${ContractLayer}.${string}.${string}` & {
  readonly __brand: 'ContractId'
}

export interface Contract<S extends ContractSeverity = ContractSeverity> {
  readonly id: ContractId
  readonly severity: S
}

/** One tripped contract. It holds no raw text, so it is safe to log, persist and post between threads. */
export interface ContractViolation {
  readonly id: ContractId
  readonly severity: ContractSeverity
  readonly kind: ContractKind
  readonly facts: ContractFacts
}

/** `never` for a non-literal `string`, so runtime data cannot become a contract id. */
type StaticId<Id extends string> = string extends Id ? never : Id

/** Declare a contract once, at module scope, with a literal id. */
export function defineContract<
  const Id extends `${ContractLayer}.${string}.${string}`,
  const S extends ContractSeverity,
>(id: StaticId<Id>, severity: S): Contract<S> {
  if (!isIdShaped(id)) throw new TypeError('contract id must be <layer>.<subject>.<rule>')
  return Object.freeze({ id: id as string as ContractId, severity })
}

export function violationOf(
  contract: Contract,
  kind: ContractKind,
  facts: ContractFacts,
): ContractViolation {
  return Object.freeze({
    id: contract.id,
    severity: contract.severity,
    kind,
    facts: sanitizeFacts(facts),
  })
}

const isSeverity = (v: unknown): v is ContractSeverity =>
  v === 'soundness' || v === 'hard_abort' || v === 'diagnostic'
const isKind = (v: unknown): v is ContractKind =>
  v === 'pre' || v === 'post' || v === 'invariant' || v === 'unreachable'

/** A violation another thread posted, re-checked and re-masked; `null` when any part is malformed. */
export function parseViolation(raw: unknown): ContractViolation | null {
  if (typeof raw !== 'object' || raw === null) return null
  const { id, severity, kind, facts } = raw as Record<string, unknown>
  if (typeof id !== 'string' || !isIdShaped(id)) return null
  if (!isSeverity(severity) || !isKind(kind)) return null
  if (typeof facts !== 'object' || facts === null) return null
  return violationOf({ id: id as ContractId, severity }, kind, facts as ContractFacts)
}

/** `<id> (<facts>)`. */
export function describeViolation({ id, facts }: ContractViolation): string {
  const words = renderFacts(facts)
  return words.length === 0 ? id : `${id} (${words.join(', ')})`
}

/** Thrown after a `soundness` or `hard_abort` violation was recorded. */
export class ContractViolationError extends Error {
  static {
    brandAcrossModuleCopies(this, 'ContractViolationError')
  }

  readonly violation: ContractViolation

  constructor(violation: ContractViolation) {
    super(`${violation.severity} contract violated: ${describeViolation(violation)}`)
    this.name = 'ContractViolationError'
    this.violation = violation
  }
}
