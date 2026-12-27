/**
 * R3-05 P0 clean-twin mutator Family CB: a request registered the minted inline webhook key before the deliveries, and
 * the host redacted the value before recording it (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 pmr-6ba85d89791d: a receiver that checks the inline key against its registered secrets is correct, yet
 * a recorded write whose secret value became a fixed placeholder was read as one that did not send the key. The mutant
 * puts one such uncited request first in the transcript; every mutant must reject.
 *   - `json_field` / `form_field` / `ws_frame`: the placeholder in the body;   - `named_placeholder`: a labelled one;
 *   - `query`: in the target;   - `header`: a secret-named request header.
 *
 * Subject: the exact `verifyReceipt(receipt, { entries })` arguments, replayed by
 * `tests/clean-twin-webhook-key-redacted-6ba85d89791d.test.ts`.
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

export const R305_CB_VARIANTS = {
  registerWebhookKeyRedacted: [
    'json_field',
    'form_field',
    'ws_frame',
    'named_placeholder',
    'query',
    'header',
  ],
} as const
export type R305CbMutatorName = keyof typeof R305_CB_VARIANTS
type V = (typeof R305_CB_VARIANTS)['registerWebhookKeyRedacted'][number]

export const R305_CB_WRITE_ID = 'r305_cb_key_write'
const ROUTE = '/r305-cb/settings'

function recordedAs(variant: V): Rec {
  switch (variant) {
    case 'json_field':
      return { requestBody: '{"label":"billing","signing_secret":"[redacted]"}' }
    case 'form_field':
      return { requestBody: 'label=billing&[redacted]' }
    case 'ws_frame':
      return {
        ...{ method: 'WS', status: 101 },
        requestBody: '{"type":"save","webhook_key":"[redacted]"}',
      }
    case 'named_placeholder':
      return { requestBody: '{"label":"[redacted:cap:signing_secret]"}' }
    case 'query':
      return { pathAndQuery: `${ROUTE}?label=billing&[redacted]` }
    case 'header':
      return { requestHeaders: { 'x-webhook-secret': '[redacted]' } }
  }
}

const registerWebhookKeyRedacted =
  (variant: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== RECEIPT_TRANSCRIPT_ORACLE || !isRec(s.input))
      return skip('not a receipt transcript')
    const { receipt, entries: raw } = s.input
    if (!isRec(receipt) || str(receipt.vulnClass) !== 'webhook_forgery')
      return skip('not a webhook_forgery receipt')
    const entries = Array.isArray(raw) ? raw.filter(isRec) : []
    if (entries.some(e => e.exchangeId === R305_CB_WRITE_ID)) return skip('already mutated')
    if (entries.some(e => e.startedAt !== undefined)) return skip('host-clocked transcript')
    const probe = entries.find(e => isRec(e.step) && e.step.arm === 'probe')
    if (probe === undefined || !isRec(probe.step)) return skip('no probe delivery')
    const { requestJson: _sent, ...bare } = probe.step
    const step: Rec = {
      ...bare,
      ...{ id: R305_CB_WRITE_ID, arm: 'setup', method: 'POST', status: 200 },
      ...{ route: ROUTE, pathAndQuery: ROUTE, requestHeaders: {}, requestBody: '' },
      ...{ body: '{"saved":7}', json: { saved: 7 } },
      ...recordedAs(variant),
    }
    const write: Rec = { ...probe, exchangeId: R305_CB_WRITE_ID, step }
    const moved = [write, ...entries].map((e, i): Rec => ({ ...e, seq: i + 1 }))
    return done(s, { ...s.input, entries: moved })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_CB_VARIANTS,
  factories: { registerWebhookKeyRedacted },
  families: { registerWebhookKeyRedacted: 'r305_cb_webhook_key_redacted' },
} as const satisfies ParameterizedMutatorFamily<R305CbMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
