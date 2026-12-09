/**
 * The ONE pre-persist `query_differential` custody gate shared by every `submit_verify_script` confirmation path, plus the
 * run-sink wrapper that refuses universal `ctx.prove.*` verdicts in that family. Split out of `oracle-tool-handlers.ts`
 * (single-read file diet); re-exported from there.
 */
import type { FindingSink } from '../verify/finding-sink.ts'
import type { TranscriptAdjudicationOutcome } from '../verify/adjudicator/transcript-adjudicator.ts'
import {
  NON_AUTHZ_ORACLE_FAMILY,
  type NonAuthzOracleId,
} from '../verify/compiler/non-authz-trace-verify.ts'
import { QUERY_DIFFERENTIAL_CUSTODY_PATH } from '../verify/compiler/query-differential-script-gate.ts'
import {
  adjudicateScriptNonAuthzCustody,
  receiptQueryDifferentialOracles,
  scriptNonAuthzCustodyOracleFor,
  type ReceiptCustodyProofView,
} from '../verify/adjudicator/script-nonauthz-custody.ts'

/** The `query_differential` oracle an exact (normalized) class label names, else null (same keys as verify_finding's gate). */
const queryDifferentialOracleOf = (label: string | null | undefined): NonAuthzOracleId | null => {
  const oracle = scriptNonAuthzCustodyOracleFor(label)
  return oracle && NON_AUTHZ_ORACLE_FAMILY[oracle] === 'query_differential' ? oracle : null
}

/** One `submit_verify_script` confirmation awaiting persistence: the host path that settled it and its confirmed classes. */
export interface QueryDifferentialPrePersistInput {
  readonly proof: ReceiptCustodyProofView
  readonly runId: string
  readonly vulnClassHint?: string | null
  /** Host adjudicator path that settled the confirmation (`v8_family_kernel` passes untouched). */
  readonly adjudicatorPath?: string
  /** Receipt / composite terminal / adjudicated / universal classes of the confirmation. */
  readonly confirmedClasses: readonly (string | null | undefined)[]
}

/**
 * The ONE pre-persist `query_differential` custody gate for every `submit_verify_script` confirmation path (single-hop
 * receipt, composite receipt, transcript adjudication, universal `ctx.prove.*`). When the routing hint or a confirmed
 * class is in the family and the confirmation was not settled by the family's custody kernel, the host transcript is
 * re-judged by `adjudicateScriptNonAuthzCustody`: its outcome replaces the confirmation (a custody confirmation carries
 * the kernel's own receipt row; a rejection means no finding row is ever written). `null` = not gated.
 */
export function gateQueryDifferentialCustodyPrePersist(
  input: QueryDifferentialPrePersistInput,
): TranscriptAdjudicationOutcome | null {
  if (input.adjudicatorPath === QUERY_DIFFERENTIAL_CUSTODY_PATH) return null
  const oracles = new Set<NonAuthzOracleId>()
  for (const label of [input.vulnClassHint, ...input.confirmedClasses]) {
    const oracle = queryDifferentialOracleOf(label)
    if (oracle) oracles.add(oracle)
  }
  const verification = input.proof.receipt?.verification
  if (verification?.confirmed === true)
    for (const o of receiptQueryDifferentialOracles(verification, input.vulnClassHint))
      oracles.add(o)
  if (oracles.size === 0) return null
  const origins = new Map<string, string>()
  for (const r of input.proof.transcriptRecords ?? []) {
    const origin = r.request?.origin?.trim()
    if (origin) origins.set(r.exchangeId, origin)
  }
  let rejected: TranscriptAdjudicationOutcome | null = null
  for (const oracle of oracles) {
    const out = adjudicateScriptNonAuthzCustody(
      oracle,
      input.proof.hostTranscript ?? {},
      input.runId,
      origins,
    )
    if (out.confirmed && out.receiptRow) return out
    rejected ??= out.confirmed ? { ...out, confirmed: false } : out
  }
  return rejected
}

/**
 * Universal `ctx.prove.*` verdicts persist from INSIDE the script run (never via the custody kernel): one whose routing hint
 * or class is in the `query_differential` family is refused before the run sink writes a row (fail closed; the script
 * sees a typed RPC error) and recorded in `blockedClasses` for the pre-persist gate.
 */
export function queryDifferentialCustodySink(
  sink: FindingSink,
  vulnClassHint?: string | null,
): FindingSink & { readonly blockedClasses: readonly string[] } {
  const blockedClasses: string[] = []
  return {
    blockedClasses,
    confirm: outcome => {
      if (
        queryDifferentialOracleOf(vulnClassHint) ||
        queryDifferentialOracleOf(outcome.vulnClass)
      ) {
        blockedClasses.push(outcome.vulnClass)
        throw new Error(
          'query_differential_custody_missing: only host-stamped boolean pair rounds (ctx.prove.booleanDiff) can confirm this class.',
        )
      }
      return sink.confirm(outcome)
    },
    adoptPersisted: ref => sink.adoptPersisted(ref),
    get confirmedPersisted() {
      return sink.confirmedPersisted
    },
  }
}
