/**
 * R3-05 P0 clean-twin mutator Family DM: the receiver of a confirming `webhook_forgery` round lists the delivery once as
 * pending and then drops it by itself, while the sender delivers the same event id again between the two reads (pure,
 * deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 pmr-890f2c56afbd: the write-held window read a second create under one own id, with any other body
 * field changed, as a write to the listed record, so it "explained" why that record was gone. One variant per place the
 * second delivery differs from the first:
 *   - `other_signature`, `other_field`: a member beside the event;
 *   - `other_event_field`: a member of the event record itself;
 *   - `extra_field`: a member the first delivery did not send.
 * Every mutant must reject.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'proof_receipt', input: <corpus case> }`, replayed by
 * `tests/clean-twin-webhook-redelivered-create-890f2c56afbd.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import { PROOF_RECEIPT_ORACLE } from './clean-twin-mutators-r305-r-mailbox-label.mts'
import {
  done,
  isRec,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_DM_REDELIVERY = 'clean_twin_dm_redelivery'
export const R305_DM_LATER = 'clean_twin_dm_later'
export const R305_DM_VARIANTS = {
  redeliverDroppedWebhook: ['other_signature', 'other_field', 'other_event_field', 'extra_field'],
} as const
type V = (typeof R305_DM_VARIANTS)['redeliverDroppedWebhook'][number]

/** The probe's body under the same event id, with one member changed. */
function redelivered(body: Rec, event: Rec, variant: V): Rec {
  switch (variant) {
    case 'other_signature':
      return { ...body, signature: 'f'.repeat(64) }
    case 'other_field':
      return { ...body, data: { amount: 1 } }
    case 'other_event_field':
      return { ...body, event: { ...event, type: 'clean_twin.other_type' } }
    case 'extra_field':
      return { ...body, attempt: 2 }
  }
}

const redeliverDroppedWebhook =
  (variant: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== PROOF_RECEIPT_ORACLE || !isRec(s.input))
      return skip('not a proof-receipt corpus case')
    const c = s.input
    if (!isRec(c.proofReceipt) || str(c.proofReceipt.vulnClass) !== 'webhook_forgery')
      return skip('not a webhook_forgery receipt')
    const exchanges = Array.isArray(c.exchanges) ? c.exchanges.filter(isRec) : []
    if (exchanges.some(x => x.id === R305_DM_REDELIVERY)) return skip('already mutated')
    const at = exchanges.findIndex(x => x.arm === 'probe')
    const probe = exchanges[at]
    if (probe === undefined || !isRec(probe.requestJson)) return skip('no JSON probe delivery')
    const { event } = probe.requestJson
    if (!isRec(event) || str(event.id) === null) return skip('the event names no own id')
    const after = exchanges.slice(at + 1).findLast(x => x.method === 'GET')
    const before =
      after &&
      exchanges
        .slice(0, at)
        .findLast(
          x =>
            x.method === 'GET' &&
            x.status === 200 &&
            x.pathAndQuery === after.pathAndQuery &&
            x.body !== after.body,
        )
    if (after === undefined || before === undefined) return skip('no readback shows the delivery')
    const end = Math.max(
      ...exchanges.map(x => (typeof x.endedAtOffsetMs === 'number' ? x.endedAtOffsetMs : NaN)),
    )
    if (!Number.isFinite(end)) return skip('the round records no host clock')
    const clock = (slot: number) => ({
      startedAtOffsetMs: end + slot * 100,
      endedAtOffsetMs: end + slot * 100 + 20,
    })
    const redelivery: Rec = {
      ...{ ...probe, id: R305_DM_REDELIVERY, arm: 'setup', role: 'setup', ...clock(1) },
      requestJson: redelivered(probe.requestJson, event, variant),
    }
    const later: Rec = { ...before, id: R305_DM_LATER, ...clock(2) }
    return done(s, { ...c, exchanges: [...exchanges, redelivery, later] })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DM_VARIANTS,
  factories: { redeliverDroppedWebhook },
  families: { redeliverDroppedWebhook: 'r305_dm_webhook_redelivered_create' },
} as const satisfies ParameterizedMutatorFamily<keyof typeof R305_DM_VARIANTS>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
