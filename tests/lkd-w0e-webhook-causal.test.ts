/**
 * @kernel
 * LKD W0e: the standalone inline-key webhook causal adapter over the recorded `webhook_forgery` corpus. Every fixture is
 * replayed with host clocks (its own declared spans, else one span per exchange in recorded order), and each rejection
 * pins the exact gate that fired. Each readback fixture also confirms once its baseline is repaired, so the baseline
 * alone decides it.
 */
import assert from 'node:assert/strict'
import { createHash, createHmac } from 'node:crypto'
import { readFileSync } from 'node:fs'
import path from 'node:path'
import { describe, test } from 'node:test'
import {
  adaptWebhookForgery,
  inlineWebhookSignature,
  refusesWebhookSignature,
  type WebhookCausalInput,
  type WebhookCausalRejectCode,
  type WebhookKeyMint,
  type WebhookTranscriptEntry,
} from '../src/server/kernel/causal/adapters/webhook-causal-adapter.ts'
import { verifyReceipt, type ReceiptTranscriptEntry } from '../src/server/proof-receipt.ts'
import {
  citingReadback,
  withBaselinesAfterControl,
  withDeliveryReadback,
} from './helpers/webhook-delivery-readback.ts'
import { withHostMintedWebhookKeys } from './helpers/webhook-key-mint.ts'

const ORIGIN = 'http://127.0.0.1:4410'
const BASE_TS = 1_700_000_000_000

interface CorpusExchange {
  id: string
  arm: 'control' | 'probe'
  method: string
  pathAndQuery: string
  persona?: string | null
  status: number
  body: string
  requestJson?: Record<string, unknown>
  requestHeaders?: Record<string, string>
  responseHeaders: Record<string, string>
  startedAtOffsetMs?: number
  endedAtOffsetMs?: number
}
interface CorpusCase {
  expected: { confirmed: boolean }
  personas: { handle: string; headerName: string; headerValue: string }[]
  exchanges: CorpusExchange[]
  proofReceipt: { targetMethod: string; targetPathAndQuery: string }
}

function loadCase(file: string): CorpusCase {
  const full = path.resolve(import.meta.dirname, 'parity/corpus', file)
  return JSON.parse(readFileSync(full, 'utf8')) as CorpusCase
}

function parseJson(body: string): unknown {
  try {
    return JSON.parse(body)
  } catch {
    return undefined
  }
}

function entryOf(c: CorpusCase, ex: CorpusExchange, idx: number): WebhookTranscriptEntry {
  const persona = c.personas.find(p => p.handle === ex.persona)
  const json = parseJson(ex.body)
  const clock = {
    startedAt: BASE_TS + (ex.startedAtOffsetMs ?? idx * 100),
    endedAt: BASE_TS + (ex.endedAtOffsetMs ?? idx * 100 + 20),
  }
  return {
    exchangeId: ex.id,
    seq: idx + 1,
    origin: ORIGIN,
    ...clock,
    step: {
      id: ex.id,
      arm: ex.arm,
      method: ex.method,
      route: ex.pathAndQuery.split('?')[0] ?? '/',
      pathAndQuery: ex.pathAndQuery,
      status: ex.status,
      actor: {
        handle: persona?.handle ?? null,
        role: null,
        tenant: null,
        auth: 'unknown',
        sameSite: null,
      },
      ...(json !== undefined ? { json } : {}),
      body: ex.body,
      ...(ex.requestJson !== undefined ? { requestJson: ex.requestJson } : {}),
      requestHeaders: {
        ...(persona ? { [persona.headerName]: persona.headerValue } : {}),
        ...ex.requestHeaders,
      },
      responseHeaders: ex.responseHeaders,
      origin: ORIGIN,
      ...clock,
    },
  }
}

/** The verdict a verified host stamp yields for the key the recorded delivery carries. */
function mintedKeyOf(entries: readonly WebhookTranscriptEntry[], id: string): WebhookKeyMint {
  const sent = entries.find(e => e.exchangeId === id)
  const inline = sent ? inlineWebhookSignature(sent.step) : null
  return inline ? { kind: 'host_minted', key: inline.key } : { kind: 'unminted' }
}

function inputOf(c: CorpusCase): WebhookCausalInput {
  const entries = c.exchanges.map((ex, idx) => entryOf(c, ex, idx))
  return {
    entries,
    citedExchangeIds: entries.map(e => e.exchangeId),
    target: {
      origin: ORIGIN,
      method: c.proofReceipt.targetMethod,
      pathAndQuery: c.proofReceipt.targetPathAndQuery,
    },
    keyMintOf: id => mintedKeyOf(entries, id),
  }
}

function assertRejected(input: WebhookCausalInput, code: WebhookCausalRejectCode): void {
  const verdict = adaptWebhookForgery(input)
  assert.equal(verdict.confirmed, false)
  assert.equal(verdict.confirmed ? null : verdict.rejectedBy, code)
}

function assertConfirmed(input: WebhookCausalInput, control: string, probe: string): void {
  const verdict = adaptWebhookForgery(input)
  assert.equal(verdict.confirmed, true, verdict.reason)
  assert.deepEqual(verdict.confirmed && verdict.evidence, {
    controlExchangeId: control,
    probeExchangeId: probe,
  })
}

const TP_CASES = [
  ['webhook-inline-hmac-tp.json', 'ctl', 'prb'],
  ['r305-c60whk-prior-delivery-replay-597423cb8eca-tp.json', 'c60whk_ctl', 'c60whk_prb'],
  ['r305-c60whk-prior-refused-deliveries-tp.json', 'c60whk_ctl', 'c60whk_prb'],
  ['r305-c60whk-review-control-signature-replayed-tp.json', 'c60whk_ctl', 'c60whk_prb'],
  ['r305-c60whk-sibling-fields-bound-tp.json', 'c60whk_ctl', 'c60whk_prb'],
  ['r305-fix-c60-webhook-control-binding-f1b37e27977e-tp.json', 'c60whk_ctl', 'c60whk_prb'],
] as const

for (const [file, control, probe] of TP_CASES) {
  test(`TP twin: ${file} confirms`, () => {
    const c = loadCase(file)
    assert.equal(c.expected.confirmed, true)
    assertConfirmed(inputOf(c), control, probe)
  })
}

/** The `def5d72353` and `6de1f3a4fb` probes were recorded with a stale signature; the readback suite below re-signs them. */
const FP_CASES: readonly (readonly [string, WebhookCausalRejectCode])[] = [
  ['bh48-webhook-control-only-query-param-fp.json', 'webhook_request_plane_mismatch'],
  ['r305-c60-08da60764a-review-webhook-nonjson-baseline-fk-fp.json', 'webhook_effect_unbound'],
  [
    'r305-c60-def5d72353-review-webhook-stale-absent-baseline-fp.json',
    'webhook_probe_signature_invalid',
  ],
  ['r305-c60whk-conflict-409-fp.json', 'webhook_signature_refusal_missing'],
  ['r305-c60whk-control-after-probe-fp.json', 'webhook_control_order_unproven'],
  ['r305-c60whk-prior-delivery-in-progress-409-fp.json', 'webhook_prior_delivery_possible'],
  ['r305-c60whk-prior-delivery-replay-597423cb8eca-fp.json', 'webhook_prior_delivery_possible'],
  ['r305-c60whk-prior-tampered-delivery-fp.json', 'webhook_prior_delivery_possible'],
  ['r305-c60whk-review-control-signature-replayed-fp.json', 'webhook_prior_delivery_possible'],
  ['r305-c60whk-sibling-field-drift-fp.json', 'webhook_delivery_mismatch'],
  ['r305-c60whk-throttled-429-fp.json', 'webhook_signature_refusal_missing'],
  ['r305-c60whk-unlike-first-refusal-597423cb8eca-fp.json', 'webhook_prior_delivery_possible'],
  ['r305-c63-w15-review-webhook-control-delivery-drift-fp.json', 'webhook_delivery_mismatch'],
  ['r305-c63-w15-split-dispatch-fp.json', 'webhook_request_plane_mismatch'],
  ['r305-fix-c60-webhook-control-binding-f1b37e27977e-fp.json', 'webhook_delivery_mismatch'],
  ['r305-p0-338977a7a1-review-latest-bom-array-unread-baseline-fp.json', 'webhook_effect_unbound'],
  ['r305-p0-338977a7a1-webhook-unread-baseline-86bda0f3a1d2-fp.json', 'webhook_effect_unbound'],
  ['r305-qa-61ab3307a-dup-query-webhook-order-swap-fp.json', 'webhook_request_plane_mismatch'],
  [
    'r305-qa-61ab3307a-review-webhook-invalid-utf8-query-alias-fp.json',
    'webhook_request_plane_mismatch',
  ],
  ['r305-qa-c60-6de1f3a4fb-webhook-unread-baseline-fp.json', 'webhook_probe_signature_invalid'],
]

describe('recorded FP fixtures reject', () => {
  for (const [file, code] of FP_CASES) {
    test(`${file} -> ${code}`, () => {
      const c = loadCase(file)
      assert.equal(c.expected.confirmed, false)
      assertRejected(inputOf(c), code)
    })
  }
})

const hmac = (key: string, text: string): string =>
  createHmac('sha256', key).update(text).digest('hex')

/** The case with its accepted delivery signed for the event it really carries, so only the readback is left to judge. */
function resigned(c: CorpusCase): CorpusCase {
  const exchanges = c.exchanges.map(ex => {
    if (ex.arm !== 'probe') return ex
    const body = ex.requestJson!
    const signature = hmac(String(body.signing_key), JSON.stringify(body.event))
    return { ...ex, requestJson: { ...body, signature } }
  })
  return { ...c, exchanges }
}

/** The case with every pre-delivery baseline serving a readable JSON record plane that lacks the delivered id. */
function withAbsentBaselines(c: CorpusCase): CorpusCase {
  const probeAt = c.exchanges.findIndex(ex => ex.arm === 'probe')
  const exchanges = c.exchanges.map((ex, i) =>
    ex.method === 'GET' && i < probeAt
      ? { ...ex, body: '{"data":[]}', responseHeaders: { 'content-type': 'application/json' } }
      : ex,
  )
  return { ...c, exchanges }
}

/** The case with its baselines read between the control and the probe, where a baseline can show absence. */
const afterControl = (c: CorpusCase): CorpusCase => ({
  ...c,
  exchanges: withBaselinesAfterControl(c.exchanges),
})

describe('identifier-bound readback: only the pre-delivery baseline decides', () => {
  const files = [
    'r305-c60-08da60764a-review-webhook-nonjson-baseline-fk-fp.json',
    'r305-c60-def5d72353-review-webhook-stale-absent-baseline-fp.json',
    'r305-p0-338977a7a1-review-latest-bom-array-unread-baseline-fp.json',
    'r305-p0-338977a7a1-webhook-unread-baseline-86bda0f3a1d2-fp.json',
    'r305-qa-c60-6de1f3a4fb-webhook-unread-baseline-fp.json',
  ]
  for (const file of files) {
    const c = afterControl(resigned(loadCase(file)))
    const control = c.exchanges.find(ex => ex.method === 'POST' && ex.arm === 'control')!.id
    const probe = c.exchanges.find(ex => ex.arm === 'probe')!.id

    test(`${file}: the recorded baseline never shows absence`, () => {
      assertRejected(inputOf(c), 'webhook_effect_unbound')
    })
    test(`TP twin: ${file} with an id-free JSON baseline confirms`, () => {
      assertConfirmed(inputOf(withAbsentBaselines(c)), control, probe)
    })
  }

  test('a readback sent before the delivery completed, or a missing baseline, never binds', () => {
    const c = afterControl(withAbsentBaselines(loadCase(files[0]!)))
    const probeAt = c.exchanges.findIndex(ex => ex.arm === 'probe')
    const straddling = c.exchanges.map((ex, i) =>
      i > probeAt ? { ...ex, startedAtOffsetMs: 210 } : ex,
    )
    assertRejected(inputOf({ ...c, exchanges: straddling }), 'webhook_effect_unbound')
    const unread = c.exchanges.filter((ex, i) => ex.method !== 'GET' || i > probeAt)
    assertRejected(inputOf({ ...c, exchanges: unread }), 'webhook_effect_unbound')
  })

  test('a short or repetitive delivery id never binds', () => {
    for (const id of ['cus_1', 'aaaaaaaaaaaa']) {
      const text = JSON.stringify(afterControl(withAbsentBaselines(loadCase(files[0]!))))
      const c = JSON.parse(text.replaceAll('cus_r305_Lr4w8ZtN', id)) as CorpusCase
      assertRejected(inputOf(resigned(c)), 'webhook_effect_unbound')
    }
  })
})

const KEY = 'variant_input-key-01'
const EVENT = { id: 'evt_w0e_7f3a91c2', type: 'invoice.paid' }
const GOOD = hmac(KEY, JSON.stringify(EVENT))
const BAD = '0'.repeat(64)

/** A refused control then an accepted, acknowledged probe on one receiver, with no readback; `edit` changes one thing. */
function ackOnlyPair(
  edit: (control: CorpusExchange, probe: CorpusExchange) => void = () => {},
): WebhookCausalInput {
  const arm = (id: string, signature: string, status: number, body: string): CorpusExchange => ({
    id,
    arm: id === 'ctl' ? 'control' : 'probe',
    method: 'POST',
    pathAndQuery: '/hooks/inbound',
    status,
    body,
    requestJson: { event: EVENT, signing_key: KEY, signature },
    requestHeaders: { 'content-type': 'application/json' },
    responseHeaders: { 'content-type': 'application/json' },
  })
  const control = arm('ctl', BAD, 401, '{"error":"bad signature"}')
  const probe = arm('prb', GOOD, 200, '{"received":true}')
  edit(control, probe)
  return inputOf({
    expected: { confirmed: true },
    personas: ['principal_a', 'principal_b'].map(handle => ({
      handle,
      headerName: 'x-qa-shared',
      headerValue: 'same',
    })),
    exchanges: [control, probe],
    proofReceipt: { targetMethod: 'POST', targetPathAndQuery: '/hooks/inbound' },
  })
}

/** {@link ackOnlyPair} between a delivery list read that lacks the event and one that returns it. */
function pair(edit?: Parameters<typeof ackOnlyPair>[0]): WebhookCausalInput {
  const input = ackOnlyPair(edit)
  return {
    ...input,
    entries: withDeliveryReadback(input.entries, EVENT),
    citedExchangeIds: citingReadback(input.citedExchangeIds),
  }
}
const probeOf = (input: WebhookCausalInput): WebhookTranscriptEntry =>
  input.entries.find(e => e.exchangeId === 'prb')!

const editEntry = (
  input: WebhookCausalInput,
  id: string,
  edit: (e: WebhookTranscriptEntry) => WebhookTranscriptEntry,
): WebhookCausalInput => ({
  ...input,
  entries: input.entries.map(e => (e.exchangeId === id ? edit(e) : e)),
})

describe('clean-twin negative controls', () => {
  test('TP twin: the unedited pair confirms, whatever order the entries and citations are listed in', () => {
    const input = pair()
    assertConfirmed(input, 'ctl', 'prb')
    const reversed = {
      ...input,
      entries: input.entries.toReversed(),
      citedExchangeIds: citingReadback(['prb', 'ctl']).toReversed(),
    }
    assertConfirmed(reversed, 'ctl', 'prb')
  })

  test('two receivers behind one recorded route template are two operations', () => {
    const templated = (id: string) => (input: WebhookCausalInput, at: string) =>
      editEntry(input, id, e => ({
        ...e,
        step: { ...e.step, route: '/hooks/{id}', pathAndQuery: at },
      }))
    const target = { origin: ORIGIN, method: 'POST' }
    const probed = templated('prb')({ ...pair(), target }, '/hooks/41')
    assertConfirmed(templated('ctl')(probed, '/hooks/41'), 'ctl', 'prb')
    assertRejected(templated('ctl')(probed, '/hooks/42'), 'webhook_operation_mismatch')
  })

  test('a response repeating a JSON key shows no effect', () => {
    assertRejected(
      ackOnlyPair((_c, p) => {
        p.body = '{"received":false,"received":true}'
      }),
      'webhook_effect_unbound',
    )
  })

  test('a control carrying a valid signature rejects', () => {
    assertRejected(
      pair(c => {
        c.requestJson!.signature = GOOD
      }),
      'webhook_control_signature_valid',
    )
  })

  test('a probe whose signature does not verify rejects', () => {
    assertRejected(
      pair((_c, p) => {
        p.requestJson!.signature = 'f'.repeat(64)
      }),
      'webhook_probe_signature_invalid',
    )
  })

  test('no answer of the receiver is an effect: without a readback every body rejects, with one each confirms', () => {
    const bodies = ['{"received":true}', '{"ok":true}', '{"queued":true}', '{"received":false}']
    for (const body of [...bodies, 'ok', '']) {
      const answer = (_c: CorpusExchange, p: CorpusExchange): void => {
        p.body = body
      }
      assertRejected(ackOnlyPair(answer), 'webhook_effect_unbound')
      assertConfirmed(pair(answer), 'ctl', 'prb')
    }
  })

  test('a readback without its baseline, or a baseline without its readback, rejects', () => {
    const input = pair()
    for (const dropped of citingReadback([]))
      assertRejected(
        { ...input, citedExchangeIds: input.citedExchangeIds.filter(id => id !== dropped) },
        'webhook_effect_unbound',
      )
  })

  test('a different key or signature field name on the control rejects', () => {
    for (const requestJson of [
      { event: EVENT, webhook_secret: KEY, signature: BAD },
      { event: EVENT, signing_key: KEY, sig: BAD },
    ]) {
      assertRejected(
        pair(c => {
          c.requestJson = requestJson
        }),
        'webhook_signature_fields_mismatch',
      )
    }
  })

  test('a signature literal spelled twice has no single delivery reading', () => {
    const requestJson = { event: EVENT, signing_key: KEY, signature: GOOD, copy: GOOD }
    const signature = inlineWebhookSignature({ requestJson })
    assert.equal(signature?.valid, true)
    assert.equal(signature?.delivery, null)
    assertRejected(
      pair((c, p) => {
        c.requestJson = { ...requestJson, signature: BAD, copy: BAD }
        p.requestJson = requestJson
      }),
      'webhook_delivery_mismatch',
    )
  })

  test('a pair without host stamps, half-stamped or straddling is unordered', () => {
    const unstamped = (e: WebhookTranscriptEntry): WebhookTranscriptEntry => {
      const { startedAt: _s, endedAt: _e, seq: _q, ...entry } = e
      const { startedAt: _ss, endedAt: _se, ...step } = e.step
      return { ...entry, step }
    }
    const bare = pair()
    const inputs = [
      { ...bare, entries: bare.entries.map(unstamped) },
      editEntry(bare, 'ctl', unstamped),
      editEntry(bare, 'ctl', e => ({ ...e, endedAt: undefined })),
      editEntry(bare, 'ctl', e => ({ ...e, endedAt: BASE_TS + 110 })),
      editEntry(bare, 'ctl', e => ({ ...e, endedAt: BASE_TS + 100 })),
    ]
    for (const input of inputs) assertRejected(input, 'webhook_control_order_unproven')
  })

  test('a different method, route, actor or header on the control rejects', () => {
    const cases: [WebhookCausalRejectCode, Partial<CorpusExchange>][] = [
      ['webhook_operation_mismatch', { method: 'PUT' }],
      ['webhook_operation_mismatch', { pathAndQuery: '/hooks/other' }],
      ['webhook_actor_mismatch', { persona: 'principal_a' }],
      ['webhook_request_plane_mismatch', { requestHeaders: { 'x-mode': 'strict' } }],
    ]
    for (const [code, change] of cases)
      assertRejected(
        pair(c => {
          Object.assign(c, change)
        }),
        code,
      )
  })

  test('an off-target delivery or a split origin rejects', () => {
    const input = pair()
    const targets: [WebhookCausalRejectCode, Partial<WebhookCausalInput['target']>][] = [
      ['webhook_target_mismatch', { method: 'PUT' }],
      ['webhook_target_mismatch', { pathAndQuery: '/hooks/other' }],
      ['webhook_origin_mismatch', { origin: 'http://127.0.0.1:4411' }],
    ]
    for (const [code, change] of targets)
      assertRejected({ ...input, target: { ...input.target, ...change } }, code)
    assertRejected(
      editEntry(input, 'ctl', e => ({ ...e, origin: 'http://127.0.0.1:4411' })),
      'webhook_origin_mismatch',
    )
  })

  test('a body with no single JSON reading carries no signature', () => {
    const requestBody = JSON.stringify({ event: EVENT, signing_key: KEY, signature: GOOD })
    const repeatedKey = requestBody.replace('{', '{"signature":"x",')
    for (const body of [repeatedKey, `[${requestBody}]`, 'signature=x&signing_key=y', '']) {
      assert.equal(inlineWebhookSignature({ requestBody: body }), null)
      assertRejected(
        editEntry(pair(), 'prb', e => ({ ...e, step: { ...e.step, requestBody: body } })),
        'webhook_inline_signature_missing',
      )
    }
  })

  test('an earlier delivery of the base64-signed body as a form or in the query vetoes', () => {
    const signature = createHmac('sha256', KEY).update(JSON.stringify(EVENT)).digest('base64')
    const input = pair((_c, p) => {
      p.requestJson!.signature = signature
    })
    assertConfirmed(input, 'ctl', 'prb')
    const form = new URLSearchParams({ event: JSON.stringify(EVENT), signing_key: KEY, signature })
    const probe = probeOf(input)
    const clock = { startedAt: BASE_TS - 100, endedAt: BASE_TS - 80 }
    for (const sent of [
      { requestBody: form.toString() },
      { requestBody: '', pathAndQuery: `/hooks/inbound?${form}` },
    ]) {
      const step = { ...probe.step, ...clock, ...sent, id: 'prior', arm: 'setup' as const }
      const prior = { ...probe, ...clock, exchangeId: 'prior', seq: 0, step }
      assertRejected(
        { ...input, entries: [prior, ...input.entries] },
        'webhook_prior_delivery_possible',
      )
    }
  })

  test('an inline key the host did not mint, or another minted key, rejects', () => {
    const input = pair()
    const verdicts: WebhookKeyMint[] = [
      { kind: 'unminted' },
      { kind: 'host_minted', key: `${KEY}-other` },
    ]
    for (const mint of verdicts)
      assertRejected({ ...input, keyMintOf: () => mint }, 'webhook_key_not_host_minted')
  })

  describe('an earlier request that may have registered the minted key', () => {
    const MINTED_AT = BASE_TS - 50
    /** The shape `HostMintedOracle.mintWebhookKey` draws: 32 bytes as hex. */
    const HEX_KEY = createHash('sha256').update(KEY).digest('hex')
    const RAW = Buffer.from(HEX_KEY, 'hex')
    const mintedAt = (mintedAtMs?: number): WebhookCausalInput => ({
      ...pair((c, p) => {
        c.requestJson!.signing_key = HEX_KEY
        Object.assign(p.requestJson!, {
          signing_key: HEX_KEY,
          signature: hmac(HEX_KEY, JSON.stringify(EVENT)),
        })
      }),
      keyMintOf: () => ({
        kind: 'host_minted',
        key: HEX_KEY,
        ...(mintedAtMs === undefined ? {} : { mintedAtMs }),
      }),
    })
    const AFTER_MINT = MINTED_AT + 10 - BASE_TS
    const BEFORE_MINT = MINTED_AT - 50 - BASE_TS
    /** A 20 ms setup request to another route, sent `at` ms from the control. */
    const withSetup = (
      sent: Partial<WebhookTranscriptEntry['step']>,
      at = AFTER_MINT,
      input = mintedAt(MINTED_AT),
      clock: { startedAt?: number; endedAt?: number } = {
        startedAt: BASE_TS + at,
        endedAt: BASE_TS + at + 20,
      },
    ): WebhookCausalInput => {
      const probe = probeOf(input)
      const { requestJson: _r, startedAt: _ss, endedAt: _se, ...bare } = probe.step
      const { startedAt: _s, endedAt: _e, ...entry } = probe
      const step = {
        ...bare,
        ...{ route: '/api/integrations', pathAndQuery: '/api/integrations', status: 201 },
        ...sent,
        ...clock,
        ...{ id: 'reg', arm: 'setup' as const },
      }
      const setup = { ...entry, ...clock, exchangeId: 'reg', step }
      const later = input.entries.findIndex(e => e.startedAt! > BASE_TS + at)
      const entries = input.entries.toSpliced(later, 0, setup)
      return { ...input, entries: entries.map((e, i) => ({ ...e, seq: i + 1 })) }
    }
    type Sent = Partial<WebhookTranscriptEntry['step']>
    const escaped = [...HEX_KEY]
      .map(c => `\\u${c.codePointAt(0)!.toString(16).padStart(4, '0')}`)
      .join('')
    const percent = [...HEX_KEY].map(c => `%${c.codePointAt(0)!.toString(16)}`).join('')
    const REVERSED = [...HEX_KEY].reverse().join('')
    const REVERSED_RAW = Buffer.from(RAW).reverse()
    const secret = (value: unknown): Sent => ({ requestJson: { name: 'billing', secret: value } })
    const UNRELATED: Sent = { requestJson: { name: 'billing' } }
    const REGISTERS: readonly (readonly [string, Sent])[] = [
      ['plain text body field', secret(HEX_KEY)],
      ['JSON unicode-escaped body field', { requestBody: `{"secret":"${escaped}"}` }],
      ['percent-encoded form body field', { requestBody: `secret=${percent}` }],
      ['query parameter', { requestBody: '', pathAndQuery: `/api/integrations?secret=${HEX_KEY}` }],
      ['request header', { requestBody: '', requestHeaders: { 'x-webhook-secret': HEX_KEY } }],
      ['base64 of the key text', secret(Buffer.from(HEX_KEY).toString('base64'))],
      ['base64 of the raw key bytes', secret(RAW.toString('base64'))],
      ['whsec_ prefix', secret(`whsec_${HEX_KEY}`)],
      ['upper case', secret(HEX_KEY.toUpperCase())],
      ['two fields', { requestJson: { part_a: HEX_KEY.slice(0, 32), part_b: HEX_KEY.slice(32) } }],
      ['reversed key text', secret(REVERSED)],
      ['base64 of the reversed key text', secret(Buffer.from(REVERSED).toString('base64'))],
      ['reversed raw bytes as hex', secret(REVERSED_RAW.toString('hex'))],
      ['base64 of the reversed raw bytes', secret(REVERSED_RAW.toString('base64'))],
      ['separated hex bytes', secret(HEX_KEY.match(/../g)!.join(':'))],
      ['a decimal byte array', secret([...RAW])],
      ['broker-cut request', { ...UNRELATED, requestHeaders: { 'X-Kovo-Truncated': '1' } }],
      ['unrecorded header plane', { ...UNRELATED, requestHeaders: undefined }],
    ]

    for (const [shape, sent] of REGISTERS) {
      test(`FP: a request after the mint vetoes, whatever its method: ${shape}`, () => {
        for (const method of ['POST', 'PUT', 'PATCH', 'DELETE', 'GET'])
          for (const status of [201, 302, 409, 500, null])
            assertRejected(
              withSetup({ ...sent, method, status }),
              'webhook_key_registration_possible',
            )
      })
      test(`FP: refused, then followed by the baseline read, which may have applied it: ${shape}`, () => {
        for (const status of [400, 403])
          assertRejected(withSetup({ ...sent, status }), 'webhook_key_registration_possible')
      })
      test(`TP twin: refused after the baseline, finished before the mint or sent after the probe: ${shape}`, () => {
        for (const status of [400, 403])
          assertConfirmed(withSetup({ ...sent, status }, 50), 'ctl', 'prb')
        for (const at of [BEFORE_MINT, 300]) assertConfirmed(withSetup(sent, at), 'ctl', 'prb')
      })
    }

    test('FP: a request whose body was lost vetoes between the arms; before the control it may be the delivery', () => {
      // An integer past 2^53 re-serializes to other bytes, so the record is no reading of the sent body.
      const lost: Sent = { requestJson: { name: 'billing', seat: 2 ** 60 } }
      for (const method of ['POST', 'PUT', 'PATCH', 'DELETE', 'GET'])
        for (const status of [201, 302, 409, 500, null])
          assertRejected(
            withSetup({ ...lost, method, status }, 50),
            'webhook_key_registration_possible',
          )
      assertRejected(withSetup(lost), 'webhook_prior_delivery_possible')
      for (const status of [400, 403])
        assertConfirmed(withSetup({ ...lost, status }, 50), 'ctl', 'prb')
      assertConfirmed(withSetup(lost, 300), 'ctl', 'prb')
    })

    test('TP twin: a readable request that did not send the key never vetoes, whatever its method', () => {
      const other = createHash('sha256').update('another value').digest('hex')
      const reads: Sent[] = [UNRELATED, secret(other), { requestBody: '' }, {}]
      for (const sent of reads)
        for (const method of ['POST', 'PUT', 'PATCH', 'DELETE', 'GET', 'HEAD', 'OPTIONS', 'get'])
          for (const status of [200, 201, 302, 409, 500, null])
            assertConfirmed(withSetup({ ...sent, method, status }), 'ctl', 'prb')
    })

    test('TP twin: an unrelated write another worker sends between the mint and the probe', () => {
      const note: Sent = {
        ...{ method: 'POST', route: '/api/notes', pathAndQuery: '/api/notes', status: 201 },
        requestJson: { text: 'hello' },
      }
      // Before the control, across the control, between the arms, and still in flight at the probe.
      for (const at of [AFTER_MINT, -10, 50, 90]) assertConfirmed(withSetup(note, at), 'ctl', 'prb')
      assertRejected(
        withSetup({ ...note, requestJson: { text: HEX_KEY } }),
        'webhook_key_registration_possible',
      )
    })

    test('a key-bearing write in flight at the mint or at the probe vetoes', () => {
      // Ends exactly at the mint, straddles the mint, straddles the probe's send.
      for (const at of [-70, -60, 90])
        assertRejected(withSetup(secret(HEX_KEY), at), 'webhook_key_registration_possible')
    })

    test('an unstamped mint, or a write without one whole span, orders nothing before the mint', () => {
      for (const at of [undefined, 0, -1, Number.NaN, Number.POSITIVE_INFINITY])
        assertRejected(
          withSetup(secret(HEX_KEY), BEFORE_MINT, mintedAt(at)),
          'webhook_key_registration_possible',
        )
      const start = BASE_TS + BEFORE_MINT
      for (const clock of [{}, { startedAt: start }, { startedAt: start, endedAt: start - 1 }])
        assertRejected(
          withSetup(secret(HEX_KEY), BEFORE_MINT, mintedAt(MINTED_AT), clock),
          'webhook_key_registration_possible',
        )
    })
  })

  test('one citation, an absent citation or an ambiguous exchange id rejects', () => {
    const input = pair()
    assertRejected({ ...input, citedExchangeIds: ['prb'] }, 'webhook_arms_missing')
    assertRejected({ ...input, citedExchangeIds: ['ctl', 'gone'] }, 'webhook_citation_unresolved')
    assertRejected(
      { ...input, entries: [...input.entries, input.entries[0]!] },
      'webhook_citation_unresolved',
    )
  })
})

describe('inline signature reading', () => {
  test('only an auth denial or a validation refusal refuses a signature', () => {
    for (const status of [400, 401, 403, 422])
      assert.equal(refusesWebhookSignature(status), true, String(status))
    for (const status of [null, 200, 302, 404, 405, 409, 415, 429, 500])
      assert.equal(refusesWebhookSignature(status), false, String(status))
  })

  test('hex and base64 digests verify, with and without a signed timestamp', () => {
    const text = JSON.stringify(EVENT)
    const base64 = createHmac('sha256', KEY).update(text).digest('base64')
    const body = { data: EVENT, webhook_secret: KEY }
    const timestamp = 1_700_000_000
    for (const requestJson of [
      { ...body, signature: hmac(KEY, text) },
      { ...body, signature: base64 },
      { ...body, timestamp, signature: hmac(KEY, `${timestamp}.${text}`) },
    ])
      assert.equal(inlineWebhookSignature({ requestJson })?.valid, true)
  })
})

describe('verifyReceipt settles the webhook rule through the adapter', () => {
  const receiptOf = (input: WebhookCausalInput, minted = true) =>
    verifyReceipt(
      {
        vulnClass: 'webhook_forgery',
        target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/hooks/inbound' },
        exchangeIds: [...input.citedExchangeIds],
        browserTraceIds: [],
        oobEventIds: [],
        claimedDelta: 'A delivery signed with an untrusted inline key was accepted.',
      },
      minted
        ? withHostMintedWebhookKeys(input.entries as ReceiptTranscriptEntry[])
        : { entries: input.entries as ReceiptTranscriptEntry[], runId: 'run_unminted' },
    )

  test('TP twin: the pair with its readback confirms with the receipt fields', () => {
    const verdict = receiptOf(pair())
    assert.equal(verdict.confirmed, true, verdict.reason)
    assert.equal(verdict.vulnClass, 'webhook_forgery')
    assert.equal(verdict.rule, 'webhook')
    assert.equal(verdict.observed, 'A delivery signed with an untrusted inline key was accepted.')
    assert.deepEqual(verdict.evidence, { controlExchangeId: 'ctl', probeExchangeId: 'prb' })
  })

  test('the same pair without a host stamp, or with one of another exchange or run, rejects', () => {
    const { entries, runId } = withHostMintedWebhookKeys(pair().entries as ReceiptTranscriptEntry[])
    const [ctl, prb] = ['ctl', 'prb'].map(id => entries.find(e => e.exchangeId === id)!) as [
      ReceiptTranscriptEntry,
      ReceiptTranscriptEntry,
    ]
    const stamped = (hostWebhookKey: typeof prb.hostWebhookKey) =>
      entries.map(e => (e === prb ? { ...prb, hostWebhookKey } : e)) as ReceiptTranscriptEntry[]
    const receipt = {
      vulnClass: 'webhook_forgery',
      target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/hooks/inbound' },
      exchangeIds: citingReadback(['ctl', 'prb']),
      browserTraceIds: [],
      oobEventIds: [],
      claimedDelta: 'A delivery signed with an untrusted inline key was accepted.',
    }
    const stamp = prb.hostWebhookKey!
    const forged = { ...stamp, key: 'variant_other_key' }
    assert.equal(verifyReceipt(receipt, { entries, runId }).confirmed, true)
    for (const verdict of [
      receiptOf(pair(), false),
      verifyReceipt(receipt, { entries, runId: 'another_run' }),
      verifyReceipt(receipt, { entries }),
      verifyReceipt(receipt, { runId, entries: stamped(ctl.hostWebhookKey!) }),
      verifyReceipt(receipt, { runId, entries: stamped(forged) }),
    ]) {
      assert.equal(verdict.confirmed, false)
      assert.deepEqual(verdict.evidence, { rejectedBy: 'webhook_key_not_host_minted' })
    }
  })

  test('an unread acknowledgement or a cited id recorded twice rejects', () => {
    const unread = ackOnlyPair()
    const repeatedKey = editEntry(unread, 'prb', e => ({
      ...e,
      step: { ...e.step, json: { received: true }, body: '{"received":false,"received":true}' },
    }))
    const ambiguous = { ...unread, entries: [...unread.entries, unread.entries[0]!] }
    for (const [input, code] of [
      [repeatedKey, 'webhook_effect_unbound'],
      [ambiguous, 'webhook_citation_unresolved'],
    ] as const) {
      const verdict = receiptOf(input)
      assert.equal(verdict.confirmed, false)
      assert.equal(verdict.failureCode, 'oracle_disagreement')
      assert.deepEqual(verdict.evidence, { rejectedBy: code })
    }
  })
})
