/**
 * C47 W0-K1 tenancy proof-window soundness leaves (pure, sync, zero I/O, fail-closed). Shared by `tenancy-canary.ts` and
 * `tenancy-context-swap.ts`:
 *  - `OriginQuiesceProof`: the broker's attestation that no foreign (sibling-worker) mutation reached the origin between
 *    the victim anchor and the readback. Absent = legacy single-worker transcript; W1-S3 mints it on every live
 *    settlement (`LiveTenancySettlementInput` in `tenancy-canary.ts` makes it required there).
 *  - `mutationMayHaveCommitted`: an intervening mutation is excluded ONLY on a clean refusal; a PRG `3xx`, async `202`,
 *    partial-commit `5xx`, unknown status, or `2xx` error envelope may have committed.
 *  - delete soundness: explicit zero-affected delete results, and HTML / throttled / unavailable readbacks of a JSON
 *    anchor, never prove a deletion.
 *  - `evidenceInvalid`: host-tagged stale-generation exchanges never earn positive (control / readback) credit.
 */
import { gqlPartialSurvivingData } from '../fact-graph/builder.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import type { OracleExchangeLike } from './tenancy-visibility.ts'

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
      readonly uncertainEpoch: false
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
      if (proof.uncertainEpoch !== false) return 'origin_quiesce_uncertain_epoch'
      if (![s, e, n, f].every(isCount) || e < s) return 'origin_quiesce_proof_invalid'
      if (f > 0) return 'foreign_mutations_in_window'
      return e - s !== n || (mode !== 'read' && n < 1) ? 'origin_quiesce_epoch_mismatch' : null
    }
    default:
      return 'origin_quiesce_proof_invalid'
  }
}

/**
 * True unless the mutation was cleanly refused: a `4xx` non-`ok` outcome, a codec-classified auth-redirect `3xx` denial (the
 * same signal that credits a denied control), or a `2xx` typed structured denial with no surviving partial data. A PRG /
 * non-auth `3xx` (`ok`), `202` (accepted async), `5xx` (partial commit), a missing status, and `2xx` error envelopes may all
 * have committed, so they stay inside the intervening-mutation window.
 */
export function mutationMayHaveCommitted(f: FactExchange): boolean {
  const s = f.status
  if (s === null || s === 202 || f.semanticOutcome === 'ok') return true
  if ((s >= 400 && s < 500) || (s >= 300 && s < 400 && f.semanticOutcome === 'denied')) return false
  return !(
    s >= 200 &&
    s < 300 &&
    f.hasTypedDenialError &&
    gqlPartialSurvivingData(f.responseJson) === null
  )
}

/** ORM / driver delete-result count keys (`deletedCount`, TypeORM `affected`, mysql2 `affectedRows`, `rowCount`, Prisma `count`). */
const DELETE_COUNT_KEYS: ReadonlySet<string> = new Set([
  'deletedcount',
  'deleted',
  'deletedids',
  'affected',
  'affectedcount',
  'affectedrows',
  'rowsaffected',
  'rowcount',
  'count',
  'n',
])
/** Explicit failure / no-op booleans on a delete result envelope. */
const DELETE_FLAG_KEYS: ReadonlySet<string> = new Set(['deleted', 'success', 'ok'])
const isRec = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)
const isZero = (v: unknown): boolean => v === 0 || v === '0' || (Array.isArray(v) && v.length === 0)
const isFalse = (v: unknown): boolean => v === false || v === 0 || v === 'false'

/**
 * The delete probe's own result declares that nothing was deleted: a bare `0` body (Sequelize `destroy` / Knex `del`), a
 * zero / empty count (`deletedCount: 0`, `affected: 0`, `deleted: []`) or an explicit `false` / `0` flag (`success: false`,
 * `deleted: false`) on the response record, a top-level result tuple (mysql2 `[{ affectedRows: 0 }, ...]`), or one envelope
 * level below (`data` / GraphQL root field). A no-op delete never proves a cross-tenant deletion, whatever the readback shows.
 */
export function deleteProbeZeroAffected(leaf: unknown, depth = 0): boolean {
  if (
    depth === 0 &&
    (leaf === 0 || (Array.isArray(leaf) && leaf.some(x => deleteProbeZeroAffected(x, 1))))
  )
    return true
  if (depth > 2 || !isRec(leaf)) return false
  for (const [k, v] of Object.entries(leaf)) {
    const nk = k.toLowerCase().replace(/[_-]/g, '')
    if ((DELETE_COUNT_KEYS.has(nk) && isZero(v)) || (DELETE_FLAG_KEYS.has(nk) && isFalse(v)))
      return true
  }
  return Object.values(leaf).some(v => deleteProbeZeroAffected(v, depth + 1))
}

const mediaType = (f: FactExchange): string =>
  (f.responseHeaders['content-type'] ?? '').split(';', 1)[0]!.trim().toLowerCase()
const isJsonMedia = (m: string): boolean => m === 'application/json' || m.endsWith('+json')
const isHtmlMedia = (m: string): boolean => m === 'text/html' || m === 'application/xhtml+xml'

/**
 * The readback cannot speak for the API object: throttled (`429`) or unavailable (`5xx`), or an HTML page (proxy /
 * gateway / SPA fallback, including an HTML `404`) answering where the JSON anchor read returned the object.
 */
export function readbackUnsound(anchorFact: FactExchange, afterFact: FactExchange): boolean {
  const s = afterFact.status
  if (s === null || s === 429 || s >= 500) return true
  return isJsonMedia(mediaType(anchorFact)) && isHtmlMedia(mediaType(afterFact))
}
