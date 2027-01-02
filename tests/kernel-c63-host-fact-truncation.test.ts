/**
 * C63-W0F: the `HostFactLog` -> `EvidenceView` seal carries the capture's truncation state and both raw header planes.
 *
 * - A response the broker cut at its size cap (reserved `x-kovo-truncated` mark, any case, any value) seals as a
 *   `capture_flagged` truncated envelope: no raw text, no JSON, no walk credit for `absent`, and no host-fact credit.
 * - The clean twin (same body, no mark) stays complete and creditable; an absent body has nothing to cut and still credits.
 * - Request and response headers cross as wire lines: case-variant spellings of one name stay separate values.
 * Rejecting bypass case `r305-c63-w0f-truncated-host-fact-fp` (parity corpus: broker-cut final readback).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import {
  assessHostFactCredit,
  sealHostFactEvidence,
} from '../src/server/host-fact-evidence-view.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { EvidenceView } from '../src/server/kernel/evidence-view/types.ts'
import {
  defaultTerminalOracleRegistry,
  type TerminalOraclePointerRef,
} from '../src/server/terminal-oracle-registry.ts'

const ORIGIN = 'https://app.example.invalid'
const BODY = '{"sku":"sku_4c1e","qty":11}'

function logWith(
  responseHeaders: Readonly<Record<string, string>>,
  body: string | null,
): HostFactLog {
  const log = new HostFactLog({ runId: 'run-c63-w0f' })
  log.recordExchange({
    exchangeId: 'fin',
    method: 'GET',
    origin: ORIGIN,
    pathAndQuery: '/api/v1/inventory/sku_4c1e',
    status: 200,
    requestHeaders: { accept: 'application/json', 'X-Mode': 'a', 'x-mode': 'b' },
    responseHeaders,
    rawResponseBody: body,
    startedAt: 1000,
    endedAt: 1010,
  })
  return log
}

function refOf(view: EvidenceView, id: string) {
  const ref = view.ref(id)
  if ('suffix' in ref) assert.fail(`${id} must seal into the view, got ${ref.suffix}`)
  return ref
}

for (const mark of ['x-kovo-truncated', 'X-Kovo-Truncated']) {
  test(`C63-W0F: a broker-cut response (${mark}) never seals as a whole capture or an absence proof`, () => {
    const sealed = sealHostFactEvidence(
      logWith({ 'content-type': 'application/json', [mark]: '1' }, BODY),
      null,
    )
    const { view } = sealed
    const ref = refOf(view, 'fin')
    assert.deepEqual(view.envelope(ref), { kind: 'truncated', cause: 'capture_flagged' })
    assert.deepEqual(view.rawBodyText(ref, 'response'), {
      kind: 'unobserved',
      suffix: 'envelope_truncated',
    })
    assert.ok('suffix' in view.responseJson(ref), 'a cut body never decodes to JSON')
    const walk = view.walkPayload(ref, 'response', 'sku_absent_marker')
    assert.notDeepEqual(view.foldWalkForCredit(walk, 'absent'), { credited: true })
    assert.equal(view.foldWalkForVeto(walk, 'present'), true)
    assert.equal(assessHostFactCredit(sealed, 'fin'), false)
  })
}

test('C63-W0F clean twin: the same body without the cut mark stays complete and creditable', () => {
  const sealed = sealHostFactEvidence(logWith({ 'content-type': 'application/json' }, BODY), null)
  const ref = refOf(sealed.view, 'fin')
  assert.equal(sealed.view.envelope(ref).kind, 'complete')
  assert.deepEqual(sealed.view.walkPayload(ref, 'response', 'sku_absent_marker').kind, 'absent')
  assert.equal(assessHostFactCredit(sealed, 'fin'), true)
})

test('C63-W0F: an exchange with no response body has nothing to cut and keeps its credit', () => {
  const sealed = sealHostFactEvidence(logWith({ 'x-kovo-truncated': '1' }, null), null)
  assert.equal(sealed.view.envelope(refOf(sealed.view, 'fin')).kind, 'absent')
  assert.equal(assessHostFactCredit(sealed, 'fin'), true)
})

test('C63-W0F: both header planes cross as wire lines without folding case-variant names', () => {
  const sealed = sealHostFactEvidence(
    logWith({ 'content-type': 'application/json', 'X-Trace': '1', 'x-trace': '2' }, BODY),
    null,
  )
  const { view } = sealed
  const ref = refOf(view, 'fin')
  const values = (plane: 'request' | 'response', name: string): readonly string[] => {
    const got = view.wireHeaders(ref, plane, name)
    assert.ok(Array.isArray(got), `${plane} ${name} must be recorded`)
    return got.map(v => view.read(v))
  }
  assert.deepEqual(values('response', 'x-trace'), ['1', '2'])
  assert.deepEqual(values('response', 'Content-Type'), ['application/json'])
  assert.deepEqual(values('request', 'x-mode'), ['a', 'b'])
  assert.deepEqual(sealed.unplaced, new Set())
})

test('C63-W0F R3-05: declared Content-Length mismatch, identity coding, and conflicting/non-decimal lengths seal truncated', () => {
  const cases: readonly [string, Readonly<Record<string, string>>][] = [
    [
      'short capture vs Content-Length',
      { 'content-type': 'application/json', 'content-length': '4096' },
    ],
    [
      'identity Content-Encoding still enforces Content-Length',
      {
        'content-type': 'application/json',
        'content-encoding': 'identity',
        'content-length': '4096',
      },
    ],
    [
      'conflicting case-variant Content-Length headers',
      {
        'content-type': 'application/json',
        'Content-Length': String(Buffer.byteLength(BODY, 'utf8')),
        'content-length': '4096',
      },
    ],
    [
      'non-decimal Content-Length header',
      { 'content-type': 'application/json', 'content-length': '27, 4096' },
    ],
  ]
  for (const [label, headers] of cases) {
    const sealed = sealHostFactEvidence(logWith(headers, BODY), null)
    const { view } = sealed
    const ref = refOf(view, 'fin')
    assert.deepEqual(
      view.envelope(ref),
      { kind: 'truncated', cause: 'declared_length_mismatch' },
      label,
    )
    assert.deepEqual(
      view.rawBodyText(ref, 'response'),
      { kind: 'unobserved', suffix: 'envelope_truncated' },
      label,
    )
    assert.ok('suffix' in view.responseJson(ref), label)
    const walk = view.walkPayload(ref, 'response', 'sku_absent_marker')
    assert.notDeepEqual(view.foldWalkForCredit(walk, 'absent'), { credited: true }, label)
    assert.equal(view.foldWalkForVeto(walk, 'present'), true, label)
    assert.equal(assessHostFactCredit(sealed, 'fin'), false, label)
  }
})

test('C63-W0F R3-05 clean twins: exact Content-Length and gzip Content-Encoding stay complete and creditable', () => {
  const exact = sealHostFactEvidence(
    logWith(
      {
        'content-type': 'application/json',
        'content-length': String(Buffer.byteLength(BODY, 'utf8')),
      },
      BODY,
    ),
    null,
  )
  assert.equal(exact.view.envelope(refOf(exact.view, 'fin')).kind, 'complete')
  assert.equal(assessHostFactCredit(exact, 'fin'), true)

  const gzipped = sealHostFactEvidence(
    logWith(
      { 'content-type': 'application/json', 'content-encoding': 'gzip', 'content-length': '10' },
      BODY,
    ),
    null,
  )
  assert.equal(gzipped.view.envelope(refOf(gzipped.view, 'fin')).kind, 'complete')
  assert.equal(assessHostFactCredit(gzipped, 'fin'), true)
})

const REVIEW_KEY = 'c63-w0f-r305-review-signing-key-01'
const REVIEW_ACTOR = {
  handle: 'member_a',
  role: 'member',
  tenant: 'tenant-a',
  auth: 'bearer',
  sameSite: null,
} as const

type Unsigned = Omit<HostTranscriptEntry, 'hostSignature'>

function econChain(finHeaders: Record<string, string>): Unsigned[] {
  const reqHeaders = { authorization: 'Bearer parity-bh77-member_a' }
  const jsonHeaders = { 'content-type': 'application/json' }
  const step = (
    id: string,
    arm: 'control' | 'probe',
    method: string,
    pathAndQuery: string,
    body: string,
    responseHeaders: Record<string, string> = jsonHeaders,
    requestJson?: unknown,
  ) => ({
    id,
    arm,
    method,
    route: pathAndQuery,
    pathAndQuery,
    status: 200,
    actor: REVIEW_ACTOR,
    json: JSON.parse(body),
    body,
    ...(requestJson !== undefined ? { requestJson } : {}),
    requestHeaders: reqHeaders,
    responseHeaders,
  })
  const order = '/api/v1/orders/ord_4c1e'
  const entry = (seq: number, s: ReturnType<typeof step>): Unsigned => ({
    exchangeId: s.id,
    seq,
    timestampMs: 1000 + seq * 200,
    origin: ORIGIN,
    actorPersona: 'member_a',
    step: s,
  })
  const pending = '{"id":"ord_4c1e","order_total":100,"status":"pending"}'
  const receipt = '{"id":"ord_4c1e","status":"paid"}'
  const paid = '{"id":"ord_4c1e","amount_paid":50,"order_total":100,"status":"paid"}'
  return [
    entry(1, step('q_base', 'control', 'GET', order, pending)),
    entry(
      2,
      step('q_checkout', 'probe', 'POST', `${order}/checkout`, receipt, jsonHeaders, {
        amount: 50,
      }),
    ),
    entry(3, step('q_fin', 'control', 'GET', order, paid, finHeaders)),
  ]
}

const ECON_POINTER: TerminalOraclePointerRef = {
  kind: 'v8_family',
  family: 'economic_conservation',
  rawInput: {
    equation: 'underpaid_fulfillment',
    baselineReadback: 'q_base',
    actions: ['q_checkout'],
    finalReadback: 'q_fin',
  },
}

test('C63-W0F R3-05 FP: an unsigned duplicate entry never strips x-kovo-truncated or Content-Length from a signed rebuilt record', () => {
  for (const [label, cutHeaders, expectedCause] of [
    [
      'broker x-kovo-truncated mark',
      { 'content-type': 'application/json', 'x-kovo-truncated': '1' },
      'capture_flagged',
    ],
    [
      'declared Content-Length cut',
      { 'content-type': 'application/json', 'content-length': '4096' },
      'declared_length_mismatch',
    ],
  ] as const) {
    const signedEntries: HostTranscriptEntry[] = econChain({ ...cutHeaders }).map(e => ({
      ...e,
      hostSignature: signHostRecord(e, REVIEW_KEY),
    }))
    // Unsigned duplicate with the same core fields but clean headers prepended: the rebuild refuses the id outright.
    const unsignedCleanFin = econChain({ 'content-type': 'application/json' }).at(-1)!
    assert.throws(
      () => HostFactLog.fromTranscript({ entries: [unsignedCleanFin, ...signedEntries] }),
      /duplicate exchange id q_fin/,
      label,
    )
    const log = HostFactLog.fromTranscript({ entries: signedEntries }, { signingKey: REVIEW_KEY })
    const sealed = sealHostFactEvidence(log, REVIEW_KEY)
    const ref = refOf(sealed.view, 'q_fin')
    assert.deepEqual(sealed.view.envelope(ref), { kind: 'truncated', cause: expectedCause }, label)
    assert.equal(assessHostFactCredit(sealed, 'q_fin'), false, label)
    const res = defaultTerminalOracleRegistry.evaluate(log, ECON_POINTER, {
      signingKey: REVIEW_KEY,
    })
    assert.equal(res.confirmed, false, label)
    assert.match(res.reason, /invalid_final_readback_signature/, label)
  }
  // Confirming twin: the same signed chain with a whole final readback.
  const whole = econChain({ 'content-type': 'application/json' }).map(e => ({
    ...e,
    hostSignature: signHostRecord(e, REVIEW_KEY),
  }))
  const wholeLog = HostFactLog.fromTranscript({ entries: whole }, { signingKey: REVIEW_KEY })
  const twin = defaultTerminalOracleRegistry.evaluate(wholeLog, ECON_POINTER, {
    signingKey: REVIEW_KEY,
  })
  assert.equal(twin.confirmed, true, twin.reason)
})

test('C63-W0F R3-05: rebuilt pre-parsed-only and non-string header truncation marks fail closed', () => {
  const preParsedCut: Unsigned = {
    exchangeId: 'lossy_cut',
    seq: 1,
    timestampMs: 1000,
    origin: ORIGIN,
    actorPersona: 'member_a',
    step: {
      id: 'lossy_cut',
      arm: 'control',
      method: 'GET',
      route: '/api/v1/inventory/sku_4c1e',
      pathAndQuery: '/api/v1/inventory/sku_4c1e',
      status: 200,
      actor: REVIEW_ACTOR,
      json: { sku: 'sku_4c1e', qty: 11 },
      responseHeaders: { 'content-type': 'application/json', 'x-kovo-truncated': '1' },
    },
  }
  const logLossy = HostFactLog.fromTranscript({
    entries: [{ ...preParsedCut, hostSignature: signHostRecord(preParsedCut, REVIEW_KEY) }],
  })
  const sealedLossy = sealHostFactEvidence(logLossy, REVIEW_KEY)
  assert.deepEqual(sealedLossy.view.envelope(refOf(sealedLossy.view, 'lossy_cut')), {
    kind: 'pre_parsed_lossy',
  })
  assert.equal(assessHostFactCredit(sealedLossy, 'lossy_cut'), false)

  const corruptHeader: Unsigned = {
    ...preParsedCut,
    exchangeId: 'corrupt_hdr',
    step: {
      ...preParsedCut.step,
      id: 'corrupt_hdr',
      body: BODY,
      responseHeaders: {
        'content-type': 'application/json',
        'x-kovo-truncated': 1 as unknown as string,
      },
    },
  }
  const logCorrupt = HostFactLog.fromTranscript({
    entries: [{ ...corruptHeader, hostSignature: signHostRecord(corruptHeader, REVIEW_KEY) }],
  })
  const sealedCorrupt = sealHostFactEvidence(logCorrupt, REVIEW_KEY)
  const refCorrupt = refOf(sealedCorrupt.view, 'corrupt_hdr')
  assert.deepEqual(sealedCorrupt.view.wireHeaders(refCorrupt, 'response', 'content-type'), {
    kind: 'unobserved',
    suffix: 'headers_unrecorded',
  })
  assert.deepEqual(sealedCorrupt.view.envelope(refCorrupt), {
    kind: 'truncated',
    cause: 'capture_flagged',
  })
  assert.equal(assessHostFactCredit(sealedCorrupt, 'corrupt_hdr'), false)
})
