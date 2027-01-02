/**
 * EP-PROBE-ISO M1 (`ep-w0-framing-bodiless`): RFC 9110 bodyless framing on the one response framer
 * (`frameResponseWireBody`) every seal adapter and the host-fact seal share.
 *
 * - A final-hop `HEAD` (no method override) or a `204` with zero captured bytes is `framed_no_content`: its envelope is
 *   complete (no false truncation veto from a representation `Content-Length`), its content is the empty body, and it
 *   never decodes (`envelope_absent`).
 * - The capture cut mark (`captureTruncated` / `x-kovo-truncated`), a malformed `Content-Length`, a `204` declaring a
 *   non-zero length, and any captured bytes on a bodiless frame all stay truncated (fail closed).
 * - `1xx` / `101 Switching Protocols` are never bodiless frames; an overridden `HEAD` stays a message body.
 * - A `304` inherits only the earlier same-URL / same-jar `200` its validator matches; otherwise its content is blind.
 * Rejecting bypass case `r305-ep-probe-iso-m1-bodiless-fp` (parity corpus: HEAD probe with captured owner bytes).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  assessHostFactCredit,
  sealHostFactEvidence,
} from '../src/server/host-fact-evidence-view.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { sealFactCustodyView } from '../src/server/kernel/evidence-view/custody-view.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import type {
  EvidenceView,
  WireBody,
  WireHeaderLines,
} from '../src/server/kernel/evidence-view/types.ts'
import {
  assessEnvelopeCompleteness,
  contentBody,
  decodeRawWireJson,
  frameResponseWireBody,
  type ResponseFrame,
} from '../src/server/kernel/evidence-view/wire-completeness.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'

const ORIGIN = 'https://app.example.invalid'
const OWNER_BODY = '{"id":"inv_7Qx","tenant_id":"tenant-a","amount_cents":42000}'
const lines = (h: Readonly<Record<string, string>>): WireHeaderLines => Object.entries(h)

const frame = (
  method: string,
  status: number,
  responseHeaders: Readonly<Record<string, string>> = {},
  extra: Partial<ResponseFrame> = {},
): ResponseFrame => ({
  method,
  status,
  target: '/api/invoices/inv_7Qx',
  requestHeaders: lines({ accept: 'application/json' }),
  responseHeaders: lines(responseHeaders),
  ...extra,
})
const framed = (text: string, f: ResponseFrame, flagged = false): WireBody =>
  frameResponseWireBody(text, null, f, flagged)

/** Seam count over frame -> envelope -> decode: how many inputs sealed as a conforming bodiless frame. */
let framingBodilessSeen = 0
function assertBodiless(body: WireBody, label: string): void {
  assert.equal(body.kind, 'framed_no_content', label)
  assert.deepEqual(assessEnvelopeCompleteness(body), { kind: 'complete', wireBytes: 0 }, label)
  assert.deepEqual(
    decodeRawWireJson(body),
    { ok: false, source: 'raw_wire', reason: 'envelope_absent' },
    label,
  )
  const content = contentBody(body)
  assert.ok(content.kind === 'raw_wire' && content.text === '', label)
  assert.deepEqual(assessEnvelopeCompleteness(content), { kind: 'complete', wireBytes: 0 }, label)
  framingBodilessSeen += 1
}
function assertCut(body: WireBody, cause: string, label: string): void {
  assert.deepEqual(assessEnvelopeCompleteness(body), { kind: 'truncated', cause }, label)
  const decoded = decodeRawWireJson(body)
  assert.ok(!decoded.ok && decoded.reason === 'envelope_truncated', label)
}

describe('bodiless framing: HEAD and 204', () => {
  test('a HEAD with a representation Content-Length (or none) seals as complete empty content', () => {
    assertBodiless(framed('', frame('HEAD', 200, { 'content-length': '4096' })), 'HEAD CL 4096')
    assertBodiless(framed('', frame('HEAD', 200)), 'HEAD without CL')
    assertBodiless(framed('', frame('HEAD', 404, { 'content-length': '19' })), 'HEAD 404 CL')
    assertBodiless(framed('', frame('HEAD', 304, { 'content-length': '19' })), 'HEAD 304 CL')
  })

  test('a 204 seals as complete empty content only with no Content-Length or Content-Length: 0', () => {
    assertBodiless(framed('', frame('DELETE', 204)), '204 without CL')
    assertBodiless(framed('', frame('POST', 204, { 'content-length': '0' })), '204 CL 0')
    assertCut(
      framed('', frame('DELETE', 204, { 'content-length': '7' })),
      'declared_length_mismatch',
      '204 CL > 0',
    )
  })

  test('captured bytes on a bodiless frame fail closed (never a decodable body)', () => {
    const headBody = framed(OWNER_BODY, frame('HEAD', 200, { 'content-length': '60' }))
    assertCut(headBody, 'bodiless_framing_violated', 'HEAD wireBytes > 0')
    assert.deepEqual(contentBody(headBody), {
      kind: 'raw_wire',
      text: '',
      wireBytes: 0,
      declaredBytes: null,
      captureTruncated: true,
    })
    assertCut(framed(OWNER_BODY, frame('DELETE', 204)), 'bodiless_framing_violated', '204 body')
  })

  test('captureTruncated / x-kovo-truncated always dominate bodiless framing', () => {
    for (const mark of ['x-kovo-truncated', 'X-Kovo-Truncated']) {
      assertCut(framed('', frame('HEAD', 200, { [mark]: '1' })), 'capture_flagged', mark)
      assertCut(framed('', frame('DELETE', 204, { [mark]: '' })), 'capture_flagged', mark)
    }
    assertCut(framed('', frame('HEAD', 200), true), 'capture_flagged', 'adapter cut flag')
  })

  test('a malformed or conflicting Content-Length still fails closed', () => {
    for (const cl of ['12, 4096', 'abc', '99999999999999999999']) {
      assertCut(
        framed('', frame('HEAD', 200, { 'content-length': cl })),
        'declared_length_mismatch',
        cl,
      )
    }
    const conflicting = frame(
      'HEAD',
      200,
      {},
      {
        responseHeaders: [
          ['Content-Length', '10'],
          ['content-length', '4096'],
        ],
      },
    )
    assertCut(framed('', conflicting), 'declared_length_mismatch', 'conflicting CL')
  })

  test('an overridden, unrecorded or non-canonical HEAD request line stays a message body', () => {
    const cut = { 'content-length': '4096' }
    const cases: readonly [string, ResponseFrame][] = [
      [
        'override header',
        frame('HEAD', 200, cut, { requestHeaders: lines({ 'X-HTTP-Method-Override': 'GET' }) }),
      ],
      [
        'x-method header',
        frame('HEAD', 200, cut, { requestHeaders: lines({ 'x-method': 'GET' }) }),
      ],
      ['_method query', frame('HEAD', 200, cut, { target: '/api/invoices/inv_7Qx?_method=GET' })],
      ['encoded _method query', frame('HEAD', 200, cut, { target: '/api/x?%5Fmethod=GET' })],
      ['undecodable query', frame('HEAD', 200, cut, { target: '/api/x?a=%E0%A4%A' })],
      ['unrecorded request plane', frame('HEAD', 200, cut, { requestHeaders: null })],
      ['lowercase method token', frame('head', 200, cut)],
      ['GET', frame('GET', 200, cut)],
    ]
    for (const [label, f] of cases) {
      const body = framed('', f)
      assert.equal(body.kind, 'raw_wire', label)
      assertCut(body, 'declared_length_mismatch', label)
    }
  })

  test('1xx / 101 Switching Protocols is never a bodiless frame (stream custody keeps its frames)', () => {
    for (const [method, status] of [
      ['GET', 101],
      ['HEAD', 101],
      ['GET', 103],
      ['DELETE', 100],
    ] as const) {
      // An interim status frames none of the content after it: capture-cut with or without a Content-Length.
      const upgrades: readonly Record<string, string>[] = [
        { upgrade: 'websocket', 'content-length': '9' },
        { upgrade: 'websocket' },
      ]
      for (const headers of upgrades) {
        const body = framed('', frame(method, status, headers))
        assert.equal(body.kind, 'raw_wire', `${method} ${status}`)
        assertCut(body, 'capture_flagged', `${method} ${status} ${JSON.stringify(headers)}`)
      }
    }
  })

  test('a pre-parsed-only record stays lossy and no record stays absent under every frame', () => {
    assert.deepEqual(frameResponseWireBody(undefined, { id: 1 }, frame('HEAD', 200), false), {
      kind: 'pre_parsed_lossy',
    })
    assert.deepEqual(frameResponseWireBody(null, null, frame('DELETE', 204), false), {
      kind: 'absent',
    })
  })
})

describe('raw-wire framing byte count', () => {
  test('wireBytes is the UTF-8 length on ASCII, multi-byte, paired and lone surrogates', () => {
    const samples = [
      '',
      'plain',
      'é',
      '€uro',
      '😀',
      'a😀b',
      '\uD83D',
      '\uDE00',
      'x\uD83Dy',
      '\uDE00\uD83D',
      '\uD83D😀',
      OWNER_BODY,
    ]
    for (const s of samples) {
      const body = frameResponseWireBody(s, null, frame('GET', 200), false)
      assert.equal(
        body.kind === 'raw_wire' && body.wireBytes,
        Buffer.byteLength(s, 'utf8'),
        JSON.stringify(s),
      )
    }
  })
})

describe('host-fact seal: bodiless HEAD vs cut HEAD', () => {
  function headLog(responseHeaders: Readonly<Record<string, string>>, body: string): HostFactLog {
    const log = new HostFactLog({ runId: 'run-ep-m1' })
    log.recordExchange({
      exchangeId: 'prb',
      method: 'HEAD',
      origin: ORIGIN,
      pathAndQuery: '/api/invoices/inv_7Qx',
      status: 200,
      requestHeaders: { accept: 'application/json' },
      responseHeaders,
      rawResponseBody: body,
      startedAt: 1000,
      endedAt: 1010,
    })
    return log
  }
  const refOf = (view: EvidenceView, id: string) => {
    const ref = view.ref(id)
    if ('suffix' in ref) return assert.fail(`${id} must seal, got ${ref.suffix}`)
    return ref
  }

  test('a HEAD with Content-Length seals complete (no false veto) and decodes to no JSON', () => {
    const sealed = sealHostFactEvidence(
      headLog({ 'content-type': 'application/json', 'content-length': '142' }, ''),
      null,
    )
    const ref = refOf(sealed.view, 'prb')
    assert.deepEqual(sealed.view.envelope(ref), { kind: 'complete', wireBytes: 0 })
    assert.deepEqual(sealed.view.responseJson(ref), {
      kind: 'unobserved',
      suffix: 'envelope_absent',
    })
    const text = sealed.view.rawBodyText(ref, 'response')
    assert.ok(!('kind' in text) && sealed.view.read(text) === '')
    const lengths = sealed.view.wireHeaders(ref, 'response', 'content-length')
    assert.ok(Array.isArray(lengths))
    assert.deepEqual(
      lengths.map(v => sealed.view.read(v)),
      ['142'],
    )
    assert.equal(assessHostFactCredit(sealed, 'prb'), true)
    framingBodilessSeen += 1
  })

  test('a HEAD carrying x-kovo-truncated, or captured bytes, never credits', () => {
    for (const [label, headers, body, cause] of [
      ['broker cut', { 'x-kovo-truncated': '1' }, '', 'capture_flagged'],
      [
        'bytes on HEAD',
        { 'content-length': String(OWNER_BODY.length) },
        OWNER_BODY,
        'bodiless_framing_violated',
      ],
    ] as const) {
      const sealed = sealHostFactEvidence(headLog(headers, body), null)
      const ref = refOf(sealed.view, 'prb')
      assert.deepEqual(sealed.view.envelope(ref), { kind: 'truncated', cause }, label)
      assert.ok('suffix' in sealed.view.responseJson(ref), label)
      const walk = sealed.view.walkPayload(ref, 'response', 'tenant-a')
      assert.notDeepEqual(sealed.view.foldWalkForCredit(walk, 'absent'), { credited: true }, label)
      assert.equal(assessHostFactCredit(sealed, 'prb'), false, label)
    }
  })
})

interface ExOpts {
  readonly cookie?: string
  readonly reqHeaders?: Readonly<Record<string, string>>
  readonly resHeaders?: Readonly<Record<string, string>>
}
function ex(
  id: string,
  seq: number,
  method: string,
  status: number,
  body: string,
  o: ExOpts = {},
): RawFactExchangeInput {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    pathAndQuery: '/api/invoices/inv_7Qx',
    actorPersona: 'member_b',
    tenant: 'tenant-b',
    status,
    requestHeaders: { cookie: o.cookie ?? 'sid=member-b', ...o.reqHeaders },
    attestedAuthHeaders: ['cookie'],
    responseHeaders: { 'content-type': 'application/json', ...o.resHeaders },
    responseBody: body,
  }
}

describe('fact custody view: bodiless and 304 content planes', () => {
  test('a bodiless HEAD reads as a complete 0-byte body; every response header stays readable', () => {
    const graph = buildEvidenceFactGraph({
      exchanges: [
        ex('h', 1, 'HEAD', 200, '', { resHeaders: { 'content-length': '60', etag: '"v1"' } }),
      ],
    })
    const view = sealFactCustodyView(graph.exchanges)
    assert.ok(view)
    const [h] = graph.exchanges as [never]
    assert.deepEqual(view.responsePayload(h), { kind: 'wire', text: '' })
    assert.equal(view.responseText(h), '')
    const fact = graph.exchanges[0]
    assert.equal(fact?.responseHeaders?.['content-length'], '60')
    assert.equal(fact?.responseHeaders?.etag, '"v1"')
    framingBodilessSeen += 1
  })

  const ETAG = { etag: '"rev-9"' }
  const seal = (exchanges: readonly RawFactExchangeInput[]) => {
    const graph = buildEvidenceFactGraph({ exchanges })
    const view = sealLiveEvidenceView({
      kind: 'fact_exchanges',
      epoch: { id: 'ep-m1' },
      custody: 'legacy_host_window',
      exchanges: graph.exchanges,
    })
    const ref = (id: string) => {
      const r = view.ref(id)
      if ('suffix' in r) return assert.fail(`${id}: ${r.suffix}`)
      return r
    }
    return { view, ref }
  }

  test('TP twin: a 304 whose If-None-Match matches the same-jar 200 ETag inherits that 200 body', () => {
    const { view, ref } = seal([
      ex('ok', 1, 'GET', 200, OWNER_BODY, { resHeaders: ETAG }),
      ex('nm', 2, 'GET', 304, '', { reqHeaders: { 'if-none-match': '"rev-9"' }, resHeaders: ETAG }),
    ])
    const text = view.rawBodyText(ref('nm'), 'response')
    assert.ok(!('kind' in text) && view.read(text) === OWNER_BODY)
    const json = view.responseJson(ref('nm'))
    assert.ok(!('kind' in json))
    assert.deepEqual(view.envelope(ref('nm')), {
      kind: 'complete',
      wireBytes: Buffer.byteLength(OWNER_BODY),
    })
  })

  test('FP-34: a weak ETag on either side never inherits, even where the opaque tags agree', () => {
    const weak = { etag: 'W/"rev-9"' }
    for (const [issued, asked, echoed] of [
      [weak, '"rev-9"', weak],
      [weak, 'W/"rev-9"', weak],
      [ETAG, 'W/"rev-9"', ETAG],
      [ETAG, '"rev-9"', weak],
    ] as const) {
      const { view, ref } = seal([
        ex('ok', 1, 'GET', 200, OWNER_BODY, { resHeaders: issued }),
        ex('nm', 2, 'GET', 304, '', { reqHeaders: { 'if-none-match': asked }, resHeaders: echoed }),
      ])
      assert.deepEqual(view.rawBodyText(ref('nm'), 'response'), {
        kind: 'unobserved',
        suffix: 'envelope_truncated',
      })
    }
  })

  test('a 304 matched by If-Modified-Since == Last-Modified inherits; a mismatch stays blind', () => {
    const lm = { 'last-modified': 'Tue, 15 Dec 2026 10:00:00 GMT' }
    const hit = seal([
      ex('ok', 1, 'GET', 200, OWNER_BODY, { resHeaders: lm }),
      ex('nm', 2, 'GET', 304, '', { reqHeaders: { 'if-modified-since': lm['last-modified'] } }),
    ])
    assert.ok(!('kind' in hit.view.responseJson(hit.ref('nm'))))
    const miss = seal([
      ex('ok', 1, 'GET', 200, OWNER_BODY, { resHeaders: lm }),
      ex('nm', 2, 'GET', 304, '', {
        reqHeaders: { 'if-modified-since': 'Mon, 14 Dec 2026 10:00:00 GMT' },
      }),
    ])
    assert.deepEqual(miss.view.responseJson(miss.ref('nm')), {
      kind: 'unobserved',
      suffix: 'envelope_truncated',
    })
  })

  test('FP: a 304 without a strict same-URL / same-jar 200 validator match stays blind', () => {
    const inm = { 'if-none-match': '"rev-9"' }
    const cases: readonly [string, readonly RawFactExchangeInput[]][] = [
      ['no earlier 200', [ex('nm', 2, 'GET', 304, '', { reqHeaders: inm })]],
      [
        'other jar (owner 200, prober 304)',
        [
          ex('ok', 1, 'GET', 200, OWNER_BODY, { cookie: 'sid=owner-a', resHeaders: ETAG }),
          ex('nm', 2, 'GET', 304, '', { reqHeaders: inm }),
        ],
      ],
      [
        'ETag mismatch',
        [
          ex('ok', 1, 'GET', 200, OWNER_BODY, { resHeaders: { etag: '"rev-8"' } }),
          ex('nm', 2, 'GET', 304, '', { reqHeaders: inm }),
        ],
      ],
      [
        '304 echoes a different ETag',
        [
          ex('ok', 1, 'GET', 200, OWNER_BODY, { resHeaders: ETAG }),
          ex('nm', 2, 'GET', 304, '', { reqHeaders: inm, resHeaders: { etag: '"rev-10"' } }),
        ],
      ],
      [
        'intervening 403 after the 200',
        [
          ex('ok', 1, 'GET', 200, OWNER_BODY, { resHeaders: ETAG }),
          ex('dn', 2, 'GET', 403, '{"error":"forbidden"}'),
          ex('nm', 3, 'GET', 304, '', { reqHeaders: inm }),
        ],
      ],
      [
        'wildcard If-None-Match',
        [
          ex('ok', 1, 'GET', 200, OWNER_BODY, { resHeaders: ETAG }),
          ex('nm', 2, 'GET', 304, '', { reqHeaders: { 'if-none-match': '*' } }),
        ],
      ],
      [
        'cut 200 issuer',
        [
          ex('ok', 1, 'GET', 200, OWNER_BODY, { resHeaders: { ...ETAG, 'x-kovo-truncated': '1' } }),
          ex('nm', 2, 'GET', 304, '', { reqHeaders: inm }),
        ],
      ],
    ]
    for (const [label, exchanges] of cases) {
      const { view, ref } = seal(exchanges)
      assert.deepEqual(
        view.rawBodyText(ref('nm'), 'response'),
        { kind: 'unobserved', suffix: 'envelope_truncated' },
        label,
      )
      assert.ok('suffix' in view.responseJson(ref('nm')), label)
      const walk = view.walkPayload(ref('nm'), 'response', 'tenant-a')
      assert.notDeepEqual(view.foldWalkForCredit(walk, 'absent'), { credited: true }, label)
    }
  })

  test('seam count: evidence_view.wire_body.framing_bodiless > 0 across frame -> envelope -> custody view', () => {
    assert.ok(framingBodilessSeen > 0)
  })
})
