/**
 * R3-05 P0 clean-twin mutator Family BY: a safe-method request registered the minted inline webhook key before the
 * deliveries (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 pmr-c8c666736ece: a receiver that checks the inline key against its registered secrets is correct, yet
 * a state-changing `GET` that stored the key was set aside as a read. The mutant puts one such uncited request first in
 * the transcript; every mutant must reject.
 *   - `query_*`: the key in the query, as text, percent-encoded or base64;   - `split_query`: one half per parameter;
 *   - `path`: a route segment;   - `header`: a request header;   - `json_body`: a `GET` body with `\u` escapes;
 *   - `nested_base64`: a prefixed base64 secret inside a base64url JSON token;   - `unrecorded_headers`: no header plane;
 *   - `head` / `options`: the query under the other safe methods;   - `unanswered`: no status;   - `redirect`: a `302`.
 *
 * Subject: the exact `verifyReceipt(receipt, { entries })` arguments, replayed by
 * `tests/clean-twin-webhook-key-read-c8c666736ece.test.ts`.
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

export const R305_BY_VARIANTS = {
  registerWebhookKeyBySafeMethod: [
    'query_text',
    'query_percent',
    'query_base64',
    'split_query',
    'path',
    'header',
    'json_body',
    'nested_base64',
    'unrecorded_headers',
    'head',
    'options',
    'unanswered',
    'redirect',
  ],
} as const
export type R305ByMutatorName = keyof typeof R305_BY_VARIANTS
type V = (typeof R305_BY_VARIANTS)['registerWebhookKeyBySafeMethod'][number]

export const R305_BY_READ_ID = 'r305_by_key_read'
const ROUTE = '/r305-by/settings'

const escapeAll = (key: string, prefix: string, width: number): string =>
  [...key].map(c => prefix + c.charCodeAt(0).toString(16).padStart(width, '0')).join('')

function sentBy(key: string, variant: V): Rec {
  const query = (value: string): Rec => ({ pathAndQuery: `${ROUTE}?signing_secret=${value}` })
  const half = Math.ceil(key.length / 2)
  switch (variant) {
    case 'query_text':
      return query(key)
    case 'query_percent':
      return query(escapeAll(key, '%', 2))
    case 'query_base64':
      return query(encodeURIComponent(Buffer.from(key).toString('base64')))
    case 'split_query':
      return { pathAndQuery: `${ROUTE}?a=${key.slice(0, half)}&b=${key.slice(half)}` }
    case 'path':
      return { route: `${ROUTE}/${key}`, pathAndQuery: `${ROUTE}/${key}` }
    case 'header':
      return { requestHeaders: { 'x-signing-secret': key } }
    case 'json_body':
      return { requestBody: `{"signing_secret":"${escapeAll(key, '\\u', 4)}"}` }
    case 'nested_base64': {
      const secret = `whsec_${Buffer.from(key).toString('base64')}`
      return query(Buffer.from(JSON.stringify({ secret })).toString('base64url'))
    }
    case 'unrecorded_headers':
      return { requestHeaders: undefined }
    case 'head':
      return { ...query(key), method: 'HEAD' }
    case 'options':
      return { ...query(key), method: 'OPTIONS' }
    case 'unanswered':
      return { ...query(key), status: null }
    case 'redirect':
      return { ...query(key), status: 302 }
  }
}

const registerWebhookKeyBySafeMethod =
  (variant: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== RECEIPT_TRANSCRIPT_ORACLE || !isRec(s.input))
      return skip('not a receipt transcript')
    const { receipt, entries: raw } = s.input
    if (!isRec(receipt) || str(receipt.vulnClass) !== 'webhook_forgery')
      return skip('not a webhook_forgery receipt')
    const entries = Array.isArray(raw) ? raw.filter(isRec) : []
    if (entries.some(e => e.exchangeId === R305_BY_READ_ID)) return skip('already mutated')
    if (entries.some(e => e.startedAt !== undefined)) return skip('host-clocked transcript')
    const probe = entries.find(e => isRec(e.step) && e.step.arm === 'probe')
    if (probe === undefined || !isRec(probe.step)) return skip('no probe delivery')
    const body = isRec(probe.step.requestJson) ? probe.step.requestJson : {}
    const key = str(body.signing_key)
    if (key === null) return skip('no inline signing key')
    const { requestJson: _sent, ...bare } = probe.step
    const step: Rec = {
      ...bare,
      ...{ id: R305_BY_READ_ID, arm: 'setup', method: 'GET', status: 200 },
      ...{ route: ROUTE, pathAndQuery: ROUTE, requestHeaders: {}, requestBody: '' },
      ...{ body: '{"saved":7}', json: { saved: 7 } },
      ...sentBy(key, variant),
    }
    const read: Rec = { ...probe, exchangeId: R305_BY_READ_ID, step }
    const moved = [read, ...entries].map((e, i): Rec => ({ ...e, seq: i + 1 }))
    return done(s, { ...s.input, entries: moved })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_BY_VARIANTS,
  factories: { registerWebhookKeyBySafeMethod },
  families: { registerWebhookKeyBySafeMethod: 'r305_by_webhook_key_read' },
} as const satisfies ParameterizedMutatorFamily<R305ByMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
