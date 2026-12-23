/**
 * R3-05 P0 clean-twin mutator (Family C, wire envelope): a 2xx redemption whose refusal envelope rides a non-JSON wire
 * body the host codec decoded (pure, deterministic, no I/O).
 *
 * Distilled from P0 kernel-r305-dj-cw-s1a-kernel-c7b584f3148f-p0-9a7643b427: the `mixed_op_race` credit side
 * (`sealedAccepted`) read only the sealed raw-wire JSON decode, so a 2xx XML / CSV refusal envelope (raw JSON decode:
 * no structured failure; host-codec record: `{ ok: false, error }`) credited the refused redemption as an over-limit
 * effect the base `isAccepted` had rejected. The mutant refuses every parallel-run redemption this way, so the
 * parallel batch witnesses no effect and the verdict must reject.
 *
 * Applies to a `mixed_op_race` oracle input with a `redeemed_artifact` witness whose parallel run carries >= 1 2xx
 * redemption. Variants name the wire codec of the refusal envelope: `xml`, `csv`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import { R305_MINT_PREFIX as P } from './clean-twin-mutators-r305-a.mts'
import {
  done,
  idOf,
  isRec,
  patchExchanges,
  skip,
  subjectRoot,
  type FuzzSubject,
  type MutationResult,
} from './clean-twin-subject.mts'

export const R305_C_CODEC_VARIANTS = {
  refuseRedemptionInCodecEnvelope: ['xml', 'csv', 'multi_status'],
} as const
export type R305CCodecMutatorName = keyof typeof R305_C_CODEC_VARIANTS
type Codec = (typeof R305_C_CODEC_VARIANTS)['refuseRedemptionInCodecEnvelope'][number]
type Mutate = (s: FuzzSubject) => MutationResult

const REFUSAL = `${P}-codec-refusal`
/** Audit 11 #3: a `207 Multi-Status` whose every item is an inner `409` refusal (the top level reads as success). */
const MULTI_STATUS_JSON = {
  results: [{ status: 409, error: { code: 'ALREADY_REDEEMED', detail: `${P}-codec-refusal` } }],
}
const ENVELOPE: {
  readonly [C in Codec]: {
    readonly mediaType: string
    readonly body: string
    readonly status?: number
    readonly json?: unknown
  }
} = {
  xml: {
    mediaType: 'application/xml',
    body: `<?xml version="1.0"?><result><ok>false</ok><error>${REFUSAL}</error></result>`,
  },
  csv: { mediaType: 'text/csv', body: `ok,error\r\nfalse,${REFUSAL}\r\n` },
  multi_status: {
    mediaType: 'application/json',
    body: JSON.stringify(MULTI_STATUS_JSON),
    status: 207,
    json: MULTI_STATUS_JSON,
  },
}

function refuse(s: FuzzSubject, codec: Codec): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== 'mixed_op_race' || !isRec(s.input))
    return skip('not a mixed_op_race oracle input')
  const { witness, parallel } = s.input
  if (!isRec(witness) || witness.kind !== 'redeemed_artifact')
    return skip('no redeemed_artifact witness')
  const arms = isRec(parallel) && Array.isArray(parallel.arms) ? parallel.arms : []
  const ids = new Set(
    arms.flatMap(a => {
      const r = isRec(a) ? a.redemption : null
      const id = idOf(r)
      return isRec(r) &&
        id !== null &&
        typeof r.status === 'number' &&
        r.status >= 200 &&
        r.status < 300
        ? [id]
        : []
    }),
  )
  if (ids.size === 0) return skip('no 2xx parallel-run redemption')
  const { mediaType, body, status, json } = ENVELOPE[codec]
  return done(
    s,
    patchExchanges(subjectRoot(s), ex =>
      ids.has(ex.exchangeId as string)
        ? {
            ...ex,
            ...(status === undefined ? {} : { status }),
            responseHeaders: { 'content-type': mediaType },
            responseBody: body,
            // The host codec's structured reading of the non-JSON envelope (what the base `isAccepted` vetoes on);
            // a JSON multi-status body is its own reading (only per-item members carry the refusal).
            responseJson: json ?? { ok: false, error: REFUSAL },
          }
        : null,
    ),
  )
}

const refuseRedemptionInCodecEnvelope =
  (v: Codec): Mutate =>
  s =>
    refuse(s, v)

export const R305_C_CODEC_FACTORIES: {
  readonly [N in R305CCodecMutatorName]: (v: Codec) => Mutate
} = { refuseRedemptionInCodecEnvelope }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 5,
  variants: R305_C_CODEC_VARIANTS,
  factories: R305_C_CODEC_FACTORIES,
  families: {
    refuseRedemptionInCodecEnvelope: 'r305_c_wire_envelope',
  },
} as const satisfies ParameterizedMutatorFamily<R305CCodecMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
