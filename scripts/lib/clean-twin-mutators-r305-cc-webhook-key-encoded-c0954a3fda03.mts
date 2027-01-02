/**
 * R3-05 P0 clean-twin mutator Family CC: the minted inline webhook key was registered before the deliveries in an
 * encoding, a byte list or a two-step flow the key scan did not read (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from three P0s on one branch: a receiver that checks the inline key against its registered secrets is correct,
 * yet a recorded registration was read as one that did not send the key. The mutant puts the uncited registration first in
 * the transcript; every mutant must reject.
 *   - `base32_*`: RFC 4648 base32 of the key text or its raw bytes, plain, lower-case in groups, or after a prefix;
 *   - `base32_basic_auth`: base32 inside a Basic header;   - `base58`: the bytes as one base58 number;
 *   - `indexed_*`: one byte or character per index, as a JSON object or form fields;   - `hex_prefixed`: `0x6d, 0x69`;
 *   - `signed_bytes`: a signed byte array;   - `step_up_*`: a refused key write, then an approval without the key.
 *
 * Subject: the exact `verifyReceipt(receipt, { entries })` arguments, replayed by
 * `tests/clean-twin-webhook-key-encoded-c0954a3fda03.test.ts`.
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

export const R305_CC_VARIANTS = {
  registerWebhookKeyEncoded: [
    'base32_bytes',
    'base32_text',
    'base32_grouped',
    'base32_prefixed',
    'base32_basic_auth',
    'base58',
    'indexed_bytes',
    'indexed_text_bytes',
    'indexed_characters',
    'indexed_form_fields',
    'hex_prefixed',
    'signed_bytes',
    'word_array',
    'octal_bytes',
    'indexed_chunks',
    'indexed_dashes',
    'step_up_403',
    'step_up_401',
  ],
} as const
export type R305CcMutatorName = keyof typeof R305_CC_VARIANTS
type V = (typeof R305_CC_VARIANTS)['registerWebhookKeyEncoded'][number]

export const R305_CC_WRITE_ID = 'r305_cc_key_write'
export const R305_CC_APPROVAL_ID = 'r305_cc_key_approval'
const ROUTE = '/r305-cc/settings'
const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
const BASE58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'

function base32(bytes: Buffer): string {
  const bits = [...bytes].map(b => b.toString(2).padStart(8, '0')).join('')
  const digits = (bits.match(/.{1,5}/g) ?? []).map(g => BASE32[parseInt(g.padEnd(5, '0'), 2)]!)
  return digits.join('').padEnd(Math.ceil(digits.length / 8) * 8, '=')
}

function base58(bytes: Buffer): string {
  let out = ''
  for (let n = BigInt(`0x${bytes.toString('hex')}`); n > 0n; n /= 58n)
    out = BASE58[Number(n % 58n)]! + out
  return out
}

/** The recorded request that sent `key`. A key that is not whole hex has no raw bytes, so its text stands for them. */
function sentBy(key: string, variant: V): Rec {
  const text = Buffer.from(key)
  const hex = Buffer.from(key, 'hex')
  const raw = hex.length * 2 === key.length ? hex : text
  const secret = (value: unknown): Rec => ({
    requestBody: JSON.stringify({ label: 'billing', signing_secret: value }),
  })
  switch (variant) {
    case 'base32_bytes':
      return secret(base32(raw))
    case 'base32_text':
      return secret(base32(text))
    case 'base32_grouped':
      return secret(base32(raw).toLowerCase().match(/.{4}/g)!.join(' '))
    case 'base32_prefixed':
      return secret(base32(Buffer.concat([Buffer.from('v1:'), raw])))
    case 'base32_basic_auth': {
      const basic = Buffer.from(`hook:${base32(raw)}`).toString('base64')
      return { requestHeaders: { 'x-hook-auth': `Basic ${basic}` } }
    }
    case 'base58':
      return secret(base58(raw))
    case 'indexed_bytes':
      return secret({ ...raw })
    case 'indexed_text_bytes':
      return secret({ ...text })
    case 'indexed_characters':
      return secret({ ...[...key] })
    case 'indexed_form_fields':
      return { requestBody: [...raw].map((b, i) => `secret%5B${i}%5D=${b}`).join('&') }
    case 'hex_prefixed':
      return secret([...raw].map(b => `0x${b.toString(16).padStart(2, '0')}`).join(', '))
    case 'signed_bytes':
      return secret([...raw].map(b => (b > 127 ? b - 256 : b)))
    case 'word_array': {
      const words = Array.from({ length: raw.length >> 2 }, (_, i) => raw.readInt32BE(i * 4))
      return secret({ words, sigBytes: raw.length })
    }
    case 'octal_bytes':
      return secret([...raw].map(b => b.toString(8).padStart(3, '0')))
    case 'indexed_chunks':
      return secret({ ...key.match(/.{8}/g) })
    case 'indexed_dashes':
      return secret([...raw].map((b, i) => `${i}-${b}`).join(','))
    case 'step_up_403':
      return { ...secret(key), status: 403 }
    case 'step_up_401':
      return { ...secret(key), status: 401 }
  }
}

const registerWebhookKeyEncoded =
  (variant: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== RECEIPT_TRANSCRIPT_ORACLE || !isRec(s.input))
      return skip('not a receipt transcript')
    const { receipt, entries: raw } = s.input
    if (!isRec(receipt) || str(receipt.vulnClass) !== 'webhook_forgery')
      return skip('not a webhook_forgery receipt')
    const entries = Array.isArray(raw) ? raw.filter(isRec) : []
    if (entries.some(e => e.exchangeId === R305_CC_WRITE_ID)) return skip('already mutated')
    if (entries.some(e => e.startedAt !== undefined)) return skip('host-clocked transcript')
    const probe = entries.find(e => isRec(e.step) && e.step.arm === 'probe')
    if (probe === undefined || !isRec(probe.step)) return skip('no probe delivery')
    const body = isRec(probe.step.requestJson) ? probe.step.requestJson : {}
    const key = str(body.signing_key)
    if (key === null) return skip('no inline signing key')
    const { requestJson: _sent, ...bare } = probe.step
    const request = (id: string, over: Rec): Rec => ({
      ...probe,
      exchangeId: id,
      step: {
        ...bare,
        ...{ id, arm: 'setup', method: 'POST', status: 200 },
        ...{ route: ROUTE, pathAndQuery: ROUTE, requestHeaders: {}, requestBody: '' },
        ...{ body: '{"saved":7}', json: { saved: 7 } },
        ...over,
      },
    })
    const write = request(R305_CC_WRITE_ID, sentBy(key, variant))
    const approval = request(R305_CC_APPROVAL_ID, { requestBody: '{"pending_change":7}' })
    const setup = variant.startsWith('step_up') ? [write, approval] : [write]
    const moved = [...setup, ...entries].map((e, i): Rec => ({ ...e, seq: i + 1 }))
    return done(s, { ...s.input, entries: moved })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_CC_VARIANTS,
  factories: { registerWebhookKeyEncoded },
  families: { registerWebhookKeyEncoded: 'r305_cc_webhook_key_encoded' },
} as const satisfies ParameterizedMutatorFamily<R305CcMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
