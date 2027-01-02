/**
 * The one-line stderr record a supervisor aborts on. The supervisor accepts a line only when it starts with
 * {@link TRIP_LINE_PREFIX} and carries the attempt's run tag and trip nonce, so text echoed by a target or a sandbox
 * cannot forge an abort. The nonce belongs to the host coordinator: never put it in a target or sandbox environment.
 */
import type { RunFolder } from '../../../shared/brands.ts'
import type { ContractViolation } from './contract.ts'
import { renderFacts } from './redact.ts'

const TRIP_LINE_PREFIX = '[contract-trip] '

// One whitespace-free word, so no field can add another field or a second line.
// @syntactic-regex: lexer `formatTripLine` — tag / nonce field of the host's own trip line
const isField = (raw: string) => /^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(raw)

export type RunTag = string & { readonly __brand: 'RunTag' }
export type TripNonce = string & { readonly __brand: 'TripNonce' }

export function parseRunTag(raw: string): RunTag | null {
  return isField(raw) ? (raw as RunTag) : null
}

export function parseTripNonce(raw: string): TripNonce | null {
  return isField(raw) ? (raw as TripNonce) : null
}

/** What a supervisor authenticates. `unsupervised`: the line is for a human reader and no supervisor accepts it. */
export type TripAuth =
  | { readonly kind: 'supervised'; readonly runTag: RunTag; readonly tripNonce: TripNonce }
  | { readonly kind: 'unsupervised' }

/** Header fields first, then the facts as `fact.<key>=<value>`, so a fact can never pose as a header field. */
export function formatTripLine(
  runId: RunFolder,
  auth: TripAuth,
  violation: ContractViolation,
): string {
  const [tag, nonce] =
    auth.kind === 'supervised' ? [auth.runTag, auth.tripNonce] : (['-', '-'] as const)
  const header = `tag=${tag} nonce=${nonce} run=${runId} sev=${violation.severity} id=${violation.id}`
  const facts = renderFacts(violation.facts).map(word => ` fact.${word}`)
  return `${TRIP_LINE_PREFIX}${header}${facts.join('')}`
}
