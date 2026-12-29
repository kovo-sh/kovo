/**
 * The identity one host-confirmed two-round proof persists under. Pure: it reads the confirming round's settled facts
 * and the prove host's routing, and names a refusal from the closed `HostReceiptRefusalCode` union when none settles.
 */
import type { ProofScriptOutcome } from '../../core/ports/kovo-scan-runtime.ts'
import type { HostReceiptRefusalCode } from '../../core/ports/reject-reason-codes.ts'
import { resolveOracleRoute } from '../../verify/coding-prove/index.ts'
import {
  confirmedOracleRefs,
  type OracleRef,
} from '../../verify/coding-prove/prove-oracle-routing.ts'
import { isUniversalProveOracle } from '../../verify/coding-prove/kovo-run-grammar.ts'

/** The identity a confirmed receipt persists under, or the typed reason the host refuses to persist it. */
export type HostReceiptIdentity =
  | { readonly kind: 'settled'; readonly oracle: string; readonly vulnClass: string }
  | {
      readonly kind: 'refused'
      readonly reasonCode: Extract<HostReceiptRefusalCode, 'oracle_not_settled_identity'>
    }

const NOT_SETTLED: HostReceiptIdentity = {
  kind: 'refused',
  reasonCode: 'oracle_not_settled_identity',
}

/** The round of a proof receipt that decided it: round 2, or round 1 where it confirmed alone. */
export function confirmingRound(outcome: ProofScriptOutcome): Record<string, unknown> | null {
  for (const round of [outcome.receipt?.['round2'], outcome.receipt?.['round1']]) {
    if (round && typeof round === 'object') return round as Record<string, unknown>
  }
  return null
}

/**
 * The oracle classes a confirmed proof settles on the board: the confirming round's own settled mode / class / oracle
 * first, then the `--mode` the prove named.
 */
export function settledOracleRefsOf(
  oracle: string,
  mode: string | null,
  outcome: ProofScriptOutcome,
): readonly OracleRef[] {
  const round = confirmingRound(outcome)
  return confirmedOracleRefs(oracle, [
    round?.['mode'],
    round?.['vulnClass'],
    round?.['oracle'],
    mode,
  ])
}

/**
 * The child oracle a confirmed universal (`--prove` without `<oracle>`) outcome settled through: the confirming
 * round's settled witness, else the verdict oracle the host reported. `null` (fail closed) when neither names a
 * concrete child oracle (still `universal`, or empty).
 */
function universalSettledOracleOf(
  round: Record<string, unknown> | null,
  outcome: ProofScriptOutcome,
): string | null {
  const witness = round?.['witness'] as { kind?: unknown; oracle?: unknown } | null | undefined
  const settled =
    witness && typeof witness === 'object' && witness.kind === 'settled'
      ? witness.oracle
      : outcome.oracle
  return typeof settled === 'string' && settled && !isUniversalProveOracle(settled) ? settled : null
}

/**
 * The persisted identity of a host-confirmed receipt: the canonical route under the confirming round's host-settled
 * class (`sqli_error`, `nosqli`, `cmdi`, ...) else the route's kernel vulnClass; for an oracle the host itself
 * settled outside the route table (a registered v8 family or a kernel single-hop vulnClass, both matched by exact id
 * in `routesOracle`) the oracle id, which IS the kernel class. A bare `--prove` (`universal`) has no identity of its
 * own: it persists under the child oracle its confirming round settled through. A confirmation no route resolves is
 * `oracle_not_settled_identity`, never `oracle_not_routable`: that code would settle the proved operation as
 * `not_applicable`.
 */
export function hostReceiptIdentity(
  routesOracle: (oracle: string) => boolean,
  oracle: string,
  outcome: ProofScriptOutcome,
): HostReceiptIdentity {
  const round = confirmingRound(outcome)
  const declared = isUniversalProveOracle(oracle)
    ? universalSettledOracleOf(round, outcome)
    : oracle
  if (declared === null) return NOT_SETTLED
  const route = resolveOracleRoute(declared)
  if (route) {
    const settledClass = round?.['vulnClass']
    const vulnClass =
      typeof settledClass === 'string' && settledClass ? settledClass : route.kernelVulnClass
    return { kind: 'settled', oracle: route.canonical, vulnClass }
  }
  return routesOracle(declared)
    ? { kind: 'settled', oracle: declared, vulnClass: declared }
    : NOT_SETTLED
}
