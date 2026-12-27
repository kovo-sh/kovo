/**
 * R3-05 P0 clean-twin mutator Family CJ: the receiver answers the signed delivery `200` as ignored and echoes the sender's
 * event, which holds an affirmative flag of its own (pure, deterministic, no I/O, kernel-free).
 *
 * Nothing in the answer states that the delivery was processed, so every mutant must reject. The flag sits:
 *   - `flag_true` / `flag_text`: one object below the deepest level an acknowledgement is credited at, `true` or text;
 *   - `flag_in_row`: at the same distance, with a list row on the way;
 *   - `flag_far_below`: near the floor of the bounded JSON walk.
 *
 * Subject: the exact `verifyReceipt(receipt, { entries })` arguments, replayed by
 * `tests/clean-twin-webhook-echoed-flag-8f59fcddc9f3.test.ts`.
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

export const R305_CJ_VARIANTS = {
  echoEventFlagInIgnoredAnswer: ['flag_true', 'flag_text', 'flag_in_row', 'flag_far_below'],
} as const
export type R305CjMutatorName = keyof typeof R305_CJ_VARIANTS
type V = (typeof R305_CJ_VARIANTS)['echoEventFlagInIgnoredAnswer'][number]

const under = (keys: readonly string[], leaf: unknown): unknown =>
  keys.reduceRight<unknown>((value, key) => ({ [key]: value }), leaf)
const ECHOED: { readonly [K in V]: unknown } = {
  flag_true: under(['data', 'object', 'settings', 'terms'], { accepted: true }),
  flag_text: under(['data', 'object', 'settings', 'parcel'], { status: 'held', received: 'true' }),
  flag_in_row: under(['data', 'items'], [{ terms: { accepted: true } }]),
  flag_far_below: under('abcdefghijklm'.split(''), { success: true }),
}

const echoEventFlagInIgnoredAnswer =
  (variant: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== RECEIPT_TRANSCRIPT_ORACLE || !isRec(s.input))
      return skip('not a receipt transcript')
    const { receipt, entries: raw } = s.input
    if (!isRec(receipt) || str(receipt.vulnClass) !== 'webhook_forgery')
      return skip('not a webhook_forgery receipt')
    const entries = Array.isArray(raw) ? raw.filter(isRec) : []
    const probe = entries.find(e => isRec(e.step) && e.step.arm === 'probe')
    if (probe === undefined || !isRec(probe.step)) return skip('no probe delivery')
    const { step } = probe
    if (isRec(step.json) && step.json.status === 'ignored') return skip('already mutated')
    // A readback bound to the delivery identifier is an effect of its own, whatever the answer says.
    if (Array.isArray(receipt.exchangeIds) && receipt.exchangeIds.length > 2)
      return skip('the receipt cites more than the two deliveries')
    const json = { status: 'ignored', event: ECHOED[variant] }
    const answered: Rec = { ...probe, step: { ...step, json, body: JSON.stringify(json) } }
    return done(s, { ...s.input, entries: entries.map(e => (e === probe ? answered : e)) })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_CJ_VARIANTS,
  factories: { echoEventFlagInIgnoredAnswer },
  families: { echoEventFlagInIgnoredAnswer: 'r305_cj_webhook_echoed_flag' },
} as const satisfies ParameterizedMutatorFamily<R305CjMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
