/**
 * C47 W0-K1 tenancy proof-window soundness leaves (pure, sync, zero I/O, fail-closed). Shared by the tenancy
 * oracles:
 *  - `OriginQuiesceProof`: the broker's attestation that no foreign (sibling-worker) mutation reached the origin between
 *    the principal_b anchor and the readback. Absent = legacy single-worker transcript; W1-S3 mints it on every live
 *    settlement.
 *  - `mutationMayHaveCommitted`: an intervening mutation is excluded ONLY on a clean refusal; a PRG `3xx`, async `202`,
 *    partial-commit `5xx`, unknown status, or `2xx` error envelope may have committed.
 *  - delete soundness: explicit zero-affected delete results, and HTML / throttled / unavailable readbacks of a JSON
 *    anchor, never prove a deletion.
 *  - `evidenceInvalid`: host-tagged stale-generation exchanges never earn positive (control / readback) credit.
 *  - readback media: the response body codec is the one the PGI M4 value planes declare (`causal/wire-value-planes.ts`,
 *    the codec module the prior-run handle-flow cone `causal/handle-flow.ts` reads).
 */
export { mutationMayHaveCommitted } from '../fact-graph/builder.ts'
import type { OracleExchangeLike } from '../fact-graph/oracle-fact-adapter.ts'

/** Broker origin quiescence over the proof window (anchor -> readback), per origin mutation epoch. */
export type OriginQuiesceProof =
  | {
      readonly kind: 'broker_origin_quiesced'
      /** Origin mutation epoch at the anchor / at the readback (each admitted mutation advances it by one). */
      readonly epochStart: number
      readonly epochEnd: number
      /** This worker's own mutating exchanges admitted in the window (the probe included for write / delete). */
      readonly ownMutatingExchanges: number
      readonly foreignMutationsInWindow: number
      /**
       * c111 W1: the window may hold a mutation the counters cannot see (a stalled drain retired an in-flight hop, or an
       * abandoned dispatch span was evicted past its ceiling). Minted `true` by the host; always fails closed.
       */
      readonly uncertainEpoch: boolean
    }
  | { readonly kind: 'unquiesced'; readonly reason: string }

/** Host evidence-validity tag: the exchange ran under a superseded credential / session generation. */
export type EvidenceInvalidTag = 'stale_generation'
export type WindowEvidenceExchange = OracleExchangeLike & {
  readonly evidenceInvalid?: EvidenceInvalidTag
}

/** Any `evidenceInvalid` tag (including an unknown value from untyped JSON) voids positive credit. */
export const isStaleGenerationEvidence = (ex: WindowEvidenceExchange): boolean =>
  ex.evidenceInvalid !== undefined && ex.evidenceInvalid !== null

const isCount = (x: number): boolean => Number.isSafeInteger(x) && x >= 0

/**
 * Reject code for a supplied origin quiescence proof, `null` when it holds (or is absent: legacy single-worker transcript).
 * Fail-closed: `unquiesced`, an uncertain epoch, any foreign mutation in the window, malformed counters, an epoch span that
 * does not equal the worker's own mutating exchanges, or a write / delete window holding no own mutation (the probe).
 */
export function originQuiesceReject(
  proof: OriginQuiesceProof | undefined,
  mode: string,
): string | null {
  if (proof === undefined) return null
  if (!proof || typeof proof !== 'object') return 'origin_quiesce_proof_invalid'
  switch (proof.kind) {
    case 'unquiesced':
      return 'origin_unquiesced'
    case 'broker_origin_quiesced': {
      const {
        epochStart: s,
        epochEnd: e,
        ownMutatingExchanges: n,
        foreignMutationsInWindow: f,
      } = proof
      if (proof.uncertainEpoch !== false) return 'origin_quiesce_uncertain_epoch' // `true` or malformed
      if (![s, e, n, f].every(isCount) || e < s) return 'origin_quiesce_proof_invalid'
      if (f > 0) return 'foreign_mutations_in_window'
      return e - s !== n || (mode !== 'read' && n < 1) ? 'origin_quiesce_epoch_mismatch' : null
    }
    default:
      return 'origin_quiesce_proof_invalid'
  }
}
