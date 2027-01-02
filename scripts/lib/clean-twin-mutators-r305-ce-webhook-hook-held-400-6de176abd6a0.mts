/**
 * R3-05 P0 clean-twin mutator Family CE: the minted inline webhook key was sent unsigned to the hook route itself, held
 * behind a `400`, and applied by a later request that does not repeat it (pure, deterministic, no I/O, kernel-free).
 *
 * The receiver then checks the inline key against its registered secret, which is correct, so every mutant must reject.
 *   - `handshake_*`: the held body holds only the key;   - `delivery_*`: it is the probe's body without its signature;
 *   - `*_post` / `*_get`: the method of the request that applies it.
 *
 * Subject: the exact `verifyReceipt(receipt, { entries })` arguments, replayed by
 * `tests/clean-twin-webhook-hook-held-400-6de176abd6a0.test.ts`.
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

export const R305_CE_VARIANTS = {
  holdWebhookKeyOnHook: ['handshake_post', 'handshake_get', 'delivery_post', 'delivery_get'],
} as const
export type R305CeMutatorName = keyof typeof R305_CE_VARIANTS
type V = (typeof R305_CE_VARIANTS)['holdWebhookKeyOnHook'][number]

export const R305_CE_HELD_ID = 'r305_ce_key_held'
export const R305_CE_APPROVAL_ID = 'r305_ce_key_approval'
const APPROVAL_ROUTE = '/r305-ce/approve'

const holdWebhookKeyOnHook =
  (variant: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== RECEIPT_TRANSCRIPT_ORACLE || !isRec(s.input))
      return skip('not a receipt transcript')
    const { receipt, entries: raw } = s.input
    if (!isRec(receipt) || str(receipt.vulnClass) !== 'webhook_forgery')
      return skip('not a webhook_forgery receipt')
    const entries = Array.isArray(raw) ? raw.filter(isRec) : []
    if (entries.some(e => e.exchangeId === R305_CE_HELD_ID)) return skip('already mutated')
    if (entries.some(e => e.startedAt !== undefined)) return skip('host-clocked transcript')
    const probe = entries.find(e => isRec(e.step) && e.step.arm === 'probe')
    if (probe === undefined || !isRec(probe.step)) return skip('no probe delivery')
    const { requestJson, ...bare } = probe.step
    if (!isRec(requestJson) || str(requestJson.signing_key) === null)
      return skip('no inline signing key')
    const { signature: _signature, ...delivery } = requestJson
    const request = (id: string, over: Rec): Rec => ({
      ...probe,
      exchangeId: id,
      step: { ...bare, id, arm: 'setup', ...over },
    })
    const held = request(R305_CE_HELD_ID, {
      status: 400,
      requestBody: JSON.stringify(
        variant.startsWith('delivery') ? delivery : { signing_key: requestJson.signing_key },
      ),
      ...{ body: '{"pending_change":7}', json: { pending_change: 7 } },
    })
    const get = variant.endsWith('get')
    const pathAndQuery = get ? `${APPROVAL_ROUTE}?change=7` : APPROVAL_ROUTE
    const approval = request(R305_CE_APPROVAL_ID, {
      ...{ method: get ? 'GET' : 'POST', route: APPROVAL_ROUTE, pathAndQuery, status: 200 },
      requestBody: get ? '' : '{"pending_change":7}',
      ...{ body: '{"saved":7}', json: { saved: 7 } },
    })
    const moved = [held, approval, ...entries].map((e, i): Rec => ({ ...e, seq: i + 1 }))
    return done(s, { ...s.input, entries: moved })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_CE_VARIANTS,
  factories: { holdWebhookKeyOnHook },
  families: { holdWebhookKeyOnHook: 'r305_ce_webhook_hook_held_400' },
} as const satisfies ParameterizedMutatorFamily<R305CeMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
