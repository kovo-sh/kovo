// @kernel @fixes recall-7eaa6da7de kernel-r305-recall-7eaa6da7d-a316f3af9778-p0-62ba61ecc2
/**
 * An unsigned delivery the hook refuses with `400` carries the minted inline key but no signature. The receiver may hold
 * that key for an approval (P0 6de176abd6a0), and any later unrefused request may be the approval, so the pair vetoes: no
 * recorded byte tells a held key from a plain refusal. The proof's own baseline read is such a request (c60-d506055caf
 * puts it after every delivery to the hook), so an unsigned request before it always vetoes. One finished before the
 * mint, one with another key and one sent after the probe never do.
 */
import assert from 'node:assert/strict'
import { createHash, createHmac } from 'node:crypto'
import { test } from 'node:test'
import { BASE_TS } from '../scripts/lib/corpus-entry-builder.mts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { verifyReceipt, type ReceiptTranscriptEntry } from '../src/server/proof-receipt.ts'
import { citingReadback, withDeliveryReadback } from './helpers/webhook-delivery-readback.ts'
import { withHostMintedWebhookKeys } from './helpers/webhook-key-mint.ts'

const ORIGIN = 'http://127.0.0.1:4417'
const HOOK = '/hooks/inbound'
const EVENT = { id: 'evt_un_5b20d9e4', type: 'invoice.paid' }
const KEY = createHash('sha256').update('minted key').digest('hex')
const UNSIGNED = { event: EVENT, signing_key: KEY }

const entryOf = (id: string, over: Partial<ImpactStep>): ReceiptTranscriptEntry => {
  const step: ImpactStep = {
    ...{ id, arm: 'setup', method: 'POST', route: HOOK, pathAndQuery: HOOK },
    actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
    ...{ status: 200, requestHeaders: {}, json: { ok: 7 }, body: '{"ok":7}', origin: ORIGIN },
    responseHeaders: { 'content-type': 'application/json' },
    ...over,
  }
  return { exchangeId: id, seq: 0, origin: ORIGIN, step }
}
const delivery = (arm: 'control' | 'probe'): ReceiptTranscriptEntry => {
  const ok = arm === 'probe'
  const valid = createHmac('sha256', KEY).update(JSON.stringify(EVENT)).digest('hex')
  const json = ok ? { received: true } : { error: 'bad signature' }
  return entryOf(arm, {
    ...{ arm, status: ok ? 200 : 401 },
    requestJson: { ...UNSIGNED, signature: ok ? valid : '0'.repeat(64) },
    ...{ json, body: JSON.stringify(json) },
  })
}
const at = (path: string): Partial<ImpactStep> => ({ route: path, pathAndQuery: path })
const unsigned = (over: Partial<ImpactStep> = {}): ReceiptTranscriptEntry =>
  entryOf('unsigned', { status: 400, requestJson: UNSIGNED, ...over })
const unrelatedGet = entryOf('list', { ...at('/api/invoices'), method: 'GET', requestBody: '' })
const approve = entryOf('approve', { ...at('/api/approve'), requestJson: { pending_change: 7 } })

const receipt = {
  vulnClass: 'webhook_forgery' as const,
  target: { origin: ORIGIN, method: 'POST', pathAndQuery: HOOK },
  exchangeIds: citingReadback(['control', 'probe']),
  browserTraceIds: [],
  oobEventIds: [],
  claimedDelta: 'A delivery signed with a sender-chosen inline key was accepted.',
}
/** Judged with the key drawn at host clock `mintedAtMs` (`0`: unstamped); entry `i` runs from `BASE_TS + i * 100` for 20 ms. */
const judgeMintedAt = (mintedAtMs: number, ...entries: ReceiptTranscriptEntry[]) =>
  verifyReceipt(
    receipt,
    withHostMintedWebhookKeys(
      withDeliveryReadback(
        entries.map((e, i) => ({ ...e, seq: i + 1 })),
        EVENT,
      ),
      undefined,
      undefined,
      mintedAtMs,
    ),
  )
const judgeAll = (...entries: ReceiptTranscriptEntry[]) => judgeMintedAt(0, ...entries)
const judge = (...setup: ReceiptTranscriptEntry[]) =>
  judgeAll(...setup, delivery('control'), delivery('probe'))
const vetoes = (label: string, v: ReturnType<typeof judge>): void => {
  assert.equal(v.confirmed, false, `${label}: ${v.reason}`)
  assert.deepEqual(v.evidence, { rejectedBy: 'webhook_key_registration_possible' }, label)
}
const confirms = (label: string, v: ReturnType<typeof judge>): void =>
  assert.equal(v.confirmed, true, `${label}: ${v.reason}`)

test('an unsigned delivery refused 400 vetoes when a later unrefused request may have applied its key', () => {
  vetoes('then an approval', judge(unsigned(), approve))
  vetoes('then a GET', judge(unsigned(), unrelatedGet))
  vetoes(
    'GET between the arms',
    judgeAll(unsigned(), delivery('control'), unrelatedGet, delivery('probe')),
  )
  const raw = { requestJson: undefined, requestBody: JSON.stringify(UNSIGNED) }
  vetoes('recorded as raw text', judge(unsigned(raw), unrelatedGet))
  vetoes('a bare handshake', judge(unsigned({ requestJson: { signing_key: KEY } }), approve))
})

test('an unsigned delivery refused 400 before the baseline vetoes: the baseline read may have applied its key', () => {
  vetoes('alone', judge(unsigned()))
  vetoes('another GET came first', judge(unrelatedGet, unsigned()))
  vetoes(
    'the later request was refused too',
    judge(unsigned(), { ...approve, step: { ...approve.step, status: 403 } }),
  )
})

test('an unsigned delivery refused 400 after the baseline leaves no baseline: a log may list what it refused', () => {
  const v = judgeAll(delivery('control'), unsigned(), delivery('probe'))
  assert.equal(v.confirmed, false, v.reason)
  assert.deepEqual(v.evidence, { rejectedBy: 'webhook_effect_unbound' })
})

test('TP twin: an unsigned delivery refused 400 that cannot have registered the key confirms', () => {
  const pair = [delivery('control'), delivery('probe')]
  confirms('before the mint', judgeMintedAt(BASE_TS + 50, unsigned(), ...pair))
  vetoes('the same request after the mint', judgeMintedAt(BASE_TS - 50, unsigned(), ...pair))
  const otherKey = createHash('sha256').update('another key').digest('hex')
  const other = { requestJson: { ...UNSIGNED, signing_key: otherKey } }
  confirms('with another key', judge(unsigned(other)))
  confirms('with another key, then a GET', judge(unsigned(other), unrelatedGet))
  confirms('after the probe', judgeAll(...pair, unsigned()))
  confirms('after the probe, then a GET', judgeAll(...pair, unsigned(), unrelatedGet))
})

test('any other refusal status keeps its veto on the hook route', () => {
  for (const status of [401, 403, 409, 422])
    for (const later of [approve, unrelatedGet])
      vetoes(`${status} then ${later.exchangeId}`, judge(unsigned({ status }), later))
})

test('a 400 on another operation or origin keeps its veto', () => {
  vetoes('another route', judge(unsigned(at('/api/webhook-secrets')), approve))
  vetoes('another path of one template', judge(unsigned({ pathAndQuery: `${HOOK}/7` }), approve))
  vetoes('another method', judge(unsigned({ method: 'PUT' }), approve))
  const origin = 'http://127.0.0.1:4418'
  vetoes('another origin', judge({ ...unsigned({ origin }), origin }, approve))
})

test('a 400 whose request has no single full reading keeps its veto', () => {
  const text = JSON.stringify(UNSIGNED)
  const bodies: Record<string, string> = {
    cut: text.slice(0, -4),
    'repeated key': `${text.slice(0, -1)},"signing_key":"${KEY}"}`,
    form: `signing_key=${KEY}`,
    list: `[${text}]`,
  }
  for (const [label, requestBody] of Object.entries(bodies))
    vetoes(label, judge(unsigned({ requestJson: undefined, requestBody }), unrelatedGet))
  const lossy = { ...UNSIGNED, sequence: 2 ** 60 } // re-serializes to other bytes, so the body is read as lost
  vetoes('lost body', judge(unsigned({ requestJson: lossy }), unrelatedGet))
  const carrierText = `POST ${HOOK}\n${text}`
  vetoes(
    'body only in the carrier',
    judge({ ...unsigned({ requestJson: undefined }), carrierText }, unrelatedGet),
  )
  const requestHeaders = { 'x-kovo-truncated': '1' }
  vetoes('marked as cut', judge(unsigned({ requestHeaders }), unrelatedGet))
  vetoes('unrecorded headers', judge(unsigned({ requestHeaders: undefined }), unrelatedGet))
})

test('a 400 that names a signature or sends the key as another field keeps its veto', () => {
  for (const signature of ['', null, 7, { v1: 'x' }])
    vetoes(
      `signature ${JSON.stringify(signature)}`,
      judge(unsigned({ requestJson: { ...UNSIGNED, signature } }), approve),
    )
  const registration = { label: 'billing', signing_secret: KEY }
  vetoes('registered as a secret', judge(unsigned({ requestJson: registration }), approve))
})

test('an unsigned delivery never covers a registration beside it', () => {
  const held = entryOf('save', {
    ...at('/api/webhook-secrets'),
    ...{ status: 403, requestJson: { signing_secret: KEY } },
  })
  vetoes('held then approved', judge(unsigned(), held, approve))
})
