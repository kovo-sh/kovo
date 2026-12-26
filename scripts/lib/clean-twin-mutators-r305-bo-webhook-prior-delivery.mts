/**
 * R3-05 P0 clean-twin mutator Family BO: the signed webhook delivery already reached the receiver before the tampered
 * control was refused (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-recall-02480d7db-5345678660d1-p0-643a73dc8c: a receiver that ignores the inline
 * signature answers the tampered copy as a reused idempotency key and the signed copy as a replay. The mutant puts an
 * uncited copy of the accepted probe first in the transcript; every mutant must reject.
 *   - `accepted`: the copy was answered like the probe; `unanswered`: no status; `server_error`: a `500` that may have
 *     stored it; `repeated_key`: accepted, but a repeated JSON key leaves its body no single reading; `other_route`:
 *     accepted on another route that shares the idempotency store; `conflict`: a `409`, the receiver already holds it;
 *     `untyped_4xx`: a `408` that may have processed it; `tampered_copy`: the control's own body, accepted;
 *     `tampered_signature`: another event accepted under the control's signature, so a replay check keyed by the signature
 *     value refuses the control; `form_encoded` / `query_signature`: the signature sent percent-encoded.
 *
 * Subject: the exact `verifyReceipt(receipt, { entries })` arguments, replayed by
 * `tests/webhook-inline-signature-prior-delivery.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import { RECEIPT_TRANSCRIPT_ORACLE } from './clean-twin-mutators-r305-ae-webhook-unread-baseline.mts'
import {
  done,
  isRec,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_BO_VARIANTS = {
  deliverSignedBodyBeforeControl: [
    'accepted',
    'unanswered',
    'server_error',
    'repeated_key',
    'other_route',
    'conflict',
    'untyped_4xx',
    'tampered_copy',
    'tampered_signature',
    'form_encoded',
    'query_signature',
  ],
} as const
export type R305BOMutatorName = keyof typeof R305_BO_VARIANTS
type V = (typeof R305_BO_VARIANTS)['deliverSignedBodyBeforeControl'][number]

const PRIOR_ID = 'r305_bo_prior_delivery'

function priorStep(step: Rec, control: Rec, variant: V): Rec {
  const prior: Rec = { ...step, id: PRIOR_ID, arm: 'setup' }
  switch (variant) {
    case 'accepted':
      return prior
    case 'unanswered':
      return { ...prior, status: null }
    case 'server_error':
      return { ...prior, status: 500 }
    case 'repeated_key': {
      const { requestJson, ...rest } = prior
      return { ...rest, requestBody: JSON.stringify(requestJson).replace('{', '{"event":null,') }
    }
    case 'other_route':
      return { ...prior, route: '/r305-bo/alias', pathAndQuery: '/r305-bo/alias' }
    case 'conflict':
      return { ...prior, status: 409 }
    case 'untyped_4xx':
      return { ...prior, status: 408 }
    case 'tampered_copy':
      return { ...prior, requestJson: control.requestJson }
    case 'tampered_signature': {
      const body = isRec(control.requestJson) ? control.requestJson : {}
      return { ...prior, requestJson: { ...body, event: { id: 'evt_r305_bo_other_5d1e' } } }
    }
    case 'form_encoded':
    case 'query_signature': {
      const { requestJson, ...rest } = prior
      const sent = Object.entries(isRec(requestJson) ? requestJson : {}).map(([k, v]) => [
        k,
        typeof v === 'string' ? v : JSON.stringify(v),
      ])
      const form = new URLSearchParams(sent).toString()
      return variant === 'form_encoded'
        ? { ...rest, requestBody: form }
        : { ...rest, requestBody: '', pathAndQuery: `${str(step.pathAndQuery)}?${form}` }
    }
  }
}

const deliverSignedBodyBeforeControl =
  (variant: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== RECEIPT_TRANSCRIPT_ORACLE || !isRec(s.input))
      return skip('not a receipt transcript')
    const { receipt, entries: raw } = s.input
    if (!isRec(receipt) || str(receipt.vulnClass) !== 'webhook_forgery')
      return skip('not a webhook_forgery receipt')
    const entries = Array.isArray(raw) ? raw.filter(isRec) : []
    if (entries.some(e => e.exchangeId === PRIOR_ID)) return skip('already mutated')
    const probe = entries.find(e => isRec(e.step) && e.step.arm === 'probe')
    if (probe === undefined || !isRec(probe.step)) return skip('no probe delivery')
    const control = entries.find(e => isRec(e.step) && e.step.arm === 'control')
    if (control === undefined || !isRec(control.step)) return skip('no control delivery')
    if (entries.some(e => e.startedAt !== undefined)) return skip('host-clocked transcript')
    const prior: Rec = {
      ...probe,
      exchangeId: PRIOR_ID,
      step: priorStep(probe.step, control.step, variant),
    }
    const moved = [prior, ...entries].map((e, i): Rec => ({ ...e, seq: i + 1 }))
    return done(s, { ...s.input, entries: moved })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_BO_VARIANTS,
  factories: { deliverSignedBodyBeforeControl },
  families: { deliverSignedBodyBeforeControl: 'r305_bo_webhook_prior_delivery' },
} as const satisfies ParameterizedMutatorFamily<R305BOMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
