/**
 * @kernel
 * PGI W1.11 Stream B (R3-05 confirmation kernel): the bearer handle-flow cone (`causal/handle-flow.ts` over
 * `causal/handle-flow-issuer-args.ts` and `causal/handle-flow-discharges.ts`) on real sealed fact projections. Each fix
 * pins the clean read it stops vetoing beside rejecting twins that differ in one wire fact:
 *  - A′ (reverted, P0 fix-forward `kernel-r305-pgi-w111-b-handl-175329d61b23-p0-318366a35c`): a presented field name
 *    of ANY lexical shape ties a structured issuer value (R4): a digit-free single-case bearer code an issuer served
 *    may be presented key-only (lower / upper-case query flag, JSON key), so the `fc15` plain-word read stays vetoed;
 *  - C: an exact `D[D] Month YYYY` calendar day in an issuer's own request args ties nothing (`pgt-aec3c0fcf8`); an
 *    impossible day, a grouped code (`4821 9930`) or a case-folded month stays vetoed;
 *  - D: a framing `Content-Type` response header (codec-named type, `charset` only) issues nothing (`r305-p0fv`
 *    `application`); vendor / `+json` types, `boundary`, quoted or other parameters stay issued;
 *  - E: the native prior-round create-then-read slot (Branch B) clears the earlier round's same-operation hop on a
 *    sibling the owner's collection create minted; a hop naming an anchor id, a twin keyed elsewhere, a second
 *    sighting of `x`, and a write hop whose sibling create differs in shape stay vetoed.
 * Pure, sync, <1s.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import type {
  WireAuthCustodyPlane,
  WireBindingHmac,
} from '../src/server/core/ports/kernel-host-ports.ts'
import {
  traceCausalHandleFlow,
  type HandleFlowVerdict,
  type PreRunVaultCustody,
} from '../src/server/kernel/causal/handle-flow.ts'
import { isCalendarDatePhrase } from '../src/server/kernel/causal/handle-flow-issuer-args.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { FactExchange, RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'

const ORIGIN = 'http://127.0.0.1:4190'
const JSON_HEADERS = { 'content-type': 'application/json' }
const DOC = 'doc_4Tm8Qx2Rk'
const REF = 'Rf7Kq2Wm9XbT'
const CANARY = 'kovo_tc_9b3e7a1d5c2f48e6a0d4c8b2e6f1a7d3'

const hmac = (h: string): WireBindingHmac => h as WireBindingHmac
const custodyOf = (persona: string, h: string): WireAuthCustodyPlane => ({
  kind: 'projected',
  custody: {
    wireCredentialAtoms: [{ carrier: 'cookie', name: 'sid', valueHmac: hmac(h) }],
    setCookieTransitions: [],
    livenessAblatedAtomHmac: null,
    hostPersonaBinding: { kind: 'persona', personaHandle: persona, atomHmacs: [hmac(h)] },
  },
})

type Over = Partial<RawFactExchangeInput>

/** One exchange at tick `seq` (host span `[4*seq, 4*seq + 1]`). */
const hop = (exchangeId: string, seq: number, over: Over = {}): RawFactExchangeInput => ({
  exchangeId,
  seq,
  sentOrder: seq * 4,
  doneOrder: seq * 4 + 1,
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: `/api/docs/${DOC}`,
  status: 200,
  requestHeaders: {},
  responseHeaders: JSON_HEADERS,
  responseBody: '{"ok":true}',
  ...over,
})

const personaHop =
  (persona: string, tenant: string, cookie: string) =>
  (id: string, seq: number, over: Over = {}): RawFactExchangeInput =>
    hop(id, seq, {
      actorPersona: persona,
      tenant,
      wireAuthCustody: custodyOf(persona, `h-${cookie}`),
      ...over,
      requestHeaders: { cookie: `sid=${cookie}`, ...over.requestHeaders },
    })
const prober = personaHop('principal_a', 'tenant-a', 'aaa')
const victim = personaHop('principal_b', 'tenant-b', 'bbb')

const VAULT: PreRunVaultCustody = {
  kind: 'attested',
  atomsByPersona: new Map([
    ['principal_a', [hmac('h-aaa')]],
    ['principal_b', [hmac('h-bbb')]],
  ]),
}

const facts = (raw: readonly RawFactExchangeInput[]): FactExchange[] => [
  ...buildEvidenceFactGraph({ exchanges: raw }).exchanges,
]

/** The cone of exchange `probe` over the rest of `raw`, with exchange `anchor` as the R2 subject. */
function flow(
  raw: readonly RawFactExchangeInput[],
  probedObjectIds: readonly string[] = [DOC],
  hostMinted: readonly string[] = [CANARY],
): HandleFlowVerdict {
  const all = facts(raw)
  const p = all.find(f => f.exchangeId === 'probe')!
  return traceCausalHandleFlow({
    probe: p,
    victimTenant: 'tenant-b',
    exchanges: all.filter(f => f !== p),
    vault: VAULT,
    unstampedAxis: 'none',
    subject: {
      anchor: all.find(f => f.exchangeId === 'anchor') ?? p,
      probedObjectIds: new Set(probedObjectIds),
    },
    hostMinted: new Set(hostMinted),
  })
}
const kind = (v: HandleFlowVerdict): string => (v.kind === 'clear' ? 'clear' : v.veto.kind)
const cited = (v: HandleFlowVerdict): string | null =>
  v.kind === 'veto' && (v.veto.kind === 'issued_handle' || v.veto.kind === 'blind_issuer')
    ? `${v.veto.issuer}>${v.veto.hop}:${v.veto.token.plane}:${v.veto.token.key}:${v.veto.token.token}`
    : null

/** The victim's create (the R2 subject anchor). */
const anchor = victim('anchor', 1, {
  method: 'POST',
  pathAndQuery: '/api/docs',
  status: 201,
  requestHeaders: JSON_HEADERS,
  requestBody: `{"title":"${CANARY}"}`,
  responseBody: `{"id":"${DOC}","title":"${CANARY}"}`,
})
/** A tenant-b 200 read before the probe whose response carries `headers` and `body`. */
const issuer = (headers: Readonly<Record<string, string>>, body = '{"ok":true}', over: Over = {}) =>
  victim('issuer', 2, {
    pathAndQuery: '/api/settings',
    responseHeaders: { ...JSON_HEADERS, ...headers },
    responseBody: body,
    ...over,
  })
/** The probe read sending `body` as its JSON request body. */
const probeSending = (body: string) =>
  prober('probe', 3, {
    method: 'POST',
    requestHeaders: JSON_HEADERS,
    requestBody: body,
    responseBody: `{"id":"${DOC}","title":"${CANARY}"}`,
  })

describe('R4 (W1.11 Fix A′ reverted): a presented field name of any shape ties a structured issuer value', () => {
  /** A tenant-b settings read serving a digit-free, single-case share code as a JSON value. */
  const served = (code: string) => issuer({}, JSON.stringify({ invite: code }))
  const probeAt = (pathAndQuery: string) => prober('probe', 3, { pathAndQuery })

  it('a key-only bearer code the issuer served as a value vetoes (JSON key, lower / upper-case flag)', () => {
    assert.equal(
      cited(flow([anchor, served('qzxvkwmt'), probeSending('{"qzxvkwmt":"x7"}')])),
      'issuer>probe:request_body:json:/qzxvkwmt:qzxvkwmt',
    )
    for (const code of ['qzxvkwmt', 'QZXVKWMT']) {
      const v = flow([anchor, served(code), probeAt(`/api/docs/${DOC}?${code}`)])
      assert.equal(kind(v), 'issued_handle', code)
      assert.equal(
        v.kind === 'veto' && v.veto.kind === 'issued_handle' ? v.veto.token.token : null,
        code,
      )
    }
  })

  it('the same code never served clears (non-vacuous), and in value position it still vetoes', () => {
    const quiet = issuer({}, '{"invite":"pending"}')
    assert.equal(kind(flow([anchor, quiet, probeSending('{"qzxvkwmt":"x7"}')])), 'clear')
    assert.equal(kind(flow([anchor, quiet, probeAt(`/api/docs/${DOC}?qzxvkwmt`)])), 'clear')
    assert.equal(
      cited(flow([anchor, served('qzxvkwmt'), probeSending('{"code":"qzxvkwmt"}')])),
      'issuer>probe:request_body:json:/code:qzxvkwmt',
    )
  })

  it('fc15: a plain field name an issuer serves as a structured value stays vetoed (no lexical discharge)', () => {
    const columns = issuer({}, '{"columns":["title","owner"]}')
    assert.equal(
      cited(flow([anchor, columns, probeSending('{"title":"x7"}')])),
      'issuer>probe:request_body:json:/title:title',
    )
  })

  it('a handle-shaped field name an issuer serves as a value still vetoes', () => {
    assert.equal(
      cited(flow([anchor, issuer({}, `{"ref":"${REF}"}`), probeSending(`{"${REF}":"x7"}`)])),
      `issuer>probe:request_body:json:/${REF}:${REF}`,
    )
  })

  it('an issuer that serves the field name only as a table header clears', () => {
    const ragged = issuer({ 'content-type': 'text/csv' }, 'title,owner\r\nquarterly\r\n')
    assert.equal(kind(flow([anchor, ragged, probeSending('{"title":"x7"}')])), 'issued_handle')
    const table = issuer({ 'content-type': 'text/csv' }, 'title,owner\r\nquarterly,owner_b\r\n')
    assert.equal(kind(flow([anchor, table, probeSending('{"title":"x7"}')])), 'clear')
  })
})

describe('W1.11 Fix C: a calendar date phrase in an issuer request ties nothing', () => {
  /** A tenant-b 200 write before the probe sending `date` in its own JSON request body. */
  const sender = (date: string) =>
    issuer({}, '{"ok":true}', {
      method: 'POST',
      requestHeaders: JSON_HEADERS,
      requestBody: JSON.stringify({ date }),
    })

  it('pgt-aec3c0fcf8: "19 December 2026" in the issuer args clears', () => {
    for (const date of ['19 December 2026', '19 Dec 2026', '5 May 2026', '29 Feb 2028'])
      assert.equal(
        kind(flow([anchor, sender(date), probeSending(JSON.stringify({ date }))])),
        'clear',
        date,
      )
  })

  it('an impossible day, a grouped code or a near-date phrase stays vetoed', () => {
    for (const value of [
      '31 Feb 2026',
      '29 Feb 2026',
      '4821 9930',
      '19 december 2026',
      '19 Sept 2026',
      '19 Dec 2026 x7',
      '119 Dec 2026',
    ])
      assert.equal(
        cited(flow([anchor, sender(value), probeSending(JSON.stringify({ date: value }))])),
        `issuer>probe:request_body:json:/date:${value}`,
        value,
      )
  })

  it('a date phrase the issuer SERVED still vetoes (only the args match is guarded)', () => {
    const date = '19 December 2026'
    assert.equal(
      cited(
        flow([
          anchor,
          issuer({}, JSON.stringify({ due: date })),
          probeSending(JSON.stringify({ date })),
        ]),
      ),
      `issuer>probe:request_body:json:/date:${date}`,
    )
  })

  it('isCalendarDatePhrase: exact grammar, real Gregorian days only', () => {
    for (const v of ['1 Jan 2026', '19 December 2026', '29 Feb 2000', '31 Dec 1999', '09 Sep 2026'])
      assert.equal(isCalendarDatePhrase(v), true, v)
    for (const v of [
      '29 Feb 1900',
      '31 Apr 2026',
      '0 Jan 2026',
      ' 19 Dec 2026',
      '19 Dec 2026 ',
      '19  Dec 2026',
      '19 DEC 2026',
      '19 Dec 26',
      '4821 9930',
      '19-Dec-2026',
    ])
      assert.equal(isCalendarDatePhrase(v), false, v)
  })
})

describe('W1.11 Fix D: a framing Content-Type response header issues nothing', () => {
  it('r305-p0fv: a codec-named media type with charset no longer ties the probe word', () => {
    for (const ct of [
      'application/json',
      'application/json; charset=utf-8',
      'application/json;charset=UTF-8',
    ])
      for (const word of ['application', 'json', 'utf'])
        assert.equal(
          kind(
            flow([
              anchor,
              issuer({ 'content-type': ct }),
              probeSending(JSON.stringify({ kind: word })),
            ]),
          ),
          'clear',
          `${ct} / ${word}`,
        )
  })

  it('vendor, +json, boundary, quoted and other parameters stay issued', () => {
    const issued: readonly [string, string][] = [
      ['application/vnd.foo+json', 'application'],
      ['application/problem+json', 'application'],
      ['multipart/form-data; boundary=xyz', 'multipart'],
      ['application/json; boundary=xyz', 'application'],
      ['application/json; charset="utf-8"', 'application'],
      ['application/json; version=2', 'application'],
      ['application/json, text/html', 'application'],
    ]
    for (const [ct, word] of issued)
      assert.notEqual(
        kind(
          flow([
            anchor,
            issuer({ 'content-type': ct }),
            probeSending(JSON.stringify({ kind: word })),
          ]),
        ),
        'clear',
        ct,
      )
    assert.equal(
      cited(
        flow([
          anchor,
          issuer({ 'content-type': 'application/vnd.foo+json' }),
          probeSending('{"kind":"application"}'),
        ]),
      ),
      'issuer>probe:request_body:json:/kind:application',
    )
  })
})

interface PinExchange {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly body: string
  readonly responseHeaders: Record<string, string>
  readonly requestJson?: unknown
}
interface Pin {
  readonly expected: { readonly confirmed: boolean }
  readonly tenancyPin: { readonly anchor: string } & (
    | { readonly factLogSeq: Record<string, number> }
    | { readonly hostOrder: Record<string, readonly [number, number]> }
  )
  readonly exchanges: readonly PinExchange[]
}

const readPin = (id: string): Pin =>
  JSON.parse(
    readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${id}.json`), 'utf8'),
  ) as Pin

/**
 * A corpus pin's exchanges as cone facts: the probe's persona is the prober, every other persona the victim, the
 * pinned anchor is the subject, the probe's leaf segment the probed id, and every `kovo_tc_` canary host-minted.
 */
function pinFlow(pin: Pin, edit: (x: PinExchange) => PinExchange = x => x): HandleFlowVerdict {
  const exchanges = pin.exchanges.map(edit)
  const prb = exchanges.find(x => x.id === 'prb')!
  const raw = exchanges.map(x => {
    const id = x.id === 'prb' ? 'probe' : x.id === pin.tenancyPin.anchor ? 'anchor' : x.id
    const over: Over = {
      method: x.method,
      pathAndQuery: x.pathAndQuery,
      status: x.status,
      responseHeaders: x.responseHeaders,
      responseBody: x.body,
      ...(x.requestJson === undefined
        ? {}
        : { requestHeaders: JSON_HEADERS, requestBody: JSON.stringify(x.requestJson) }),
    }
    const tp = pin.tenancyPin
    const seq = 'factLogSeq' in tp ? tp.factLogSeq[x.id]! : tp.hostOrder[x.id]![0]
    if (x.persona === null) return hop(id, seq, over)
    return (x.persona === prb.persona ? prober : victim)(id, seq, over)
  })
  const text = JSON.stringify(exchanges)
  const canaries = [...new Set(text.match(/kovo_tc_[0-9a-f]{32}/g) ?? [])]
  return flow(raw, [prb.pathAndQuery.split('/').at(-1)!], canaries)
}

/** `pin` with exchange `id`'s fields replaced. */
const editing =
  (id: string, over: Partial<PinExchange>) =>
  (x: PinExchange): PinExchange =>
    x.id === id ? { ...x, ...over } : x

describe('W1.11 Fix E: the native prior-round create-then-read slot (Branch B)', () => {
  const uuidTp = readPin('tenancy-prior-round-uuid-earlier-object-tp')
  const X = '3f2a9c1e-7b4d-4e8a-9c1f-2d3e4f5a6b7c'

  it('tenancy-prior-round-uuid-earlier-object-tp: the earlier same-op read of a collection sibling clears', () => {
    assert.equal(uuidTp.expected.confirmed, true)
    assert.equal(kind(pinFlow(uuidTp)), 'clear')
  })

  it('tenancy-prior-round-uuid-earlier-object-names-vid-fp: a hop naming the anchor id stays vetoed', () => {
    const fp = readPin('tenancy-prior-round-uuid-earlier-object-names-vid-fp')
    assert.equal(fp.expected.confirmed, false)
    assert.equal(cited(pinFlow(fp)), `r1_create>r1_read:path:3:${X}`)
  })

  it('the twin keyed elsewhere, another sighting of x, or a twin at another route stays vetoed', () => {
    const fp = readPin('tenancy-prior-round-uuid-earlier-object-keyed-elsewhere-fp')
    assert.equal(fp.expected.confirmed, false)
    assert.equal(cited(pinFlow(fp)), `r1_create>r1_read:path:3:${X}`)
    // soleSight: the owner's own anchor read also lists x (any order), so x was not the create's sole sight.
    const listed = editing('setup', {
      body: `{"id":"9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d","note":"kovo_tc_3b7e1a9d5c2f8e4b6a0d9c3f7e1b5a82","prev":"${X}"}`,
    })
    assert.notEqual(kind(pinFlow(uuidTp, listed)), 'clear')
    assert.notEqual(
      kind(pinFlow(uuidTp, editing('r1_create', { pathAndQuery: '/api/imports' }))),
      'clear',
    )
    assert.notEqual(kind(pinFlow(uuidTp, editing('r1_create', { method: 'PUT' }))), 'clear')
    assert.notEqual(kind(pinFlow(uuidTp, editing('r1_create', { status: 403 }))), 'clear')
  })

  it('known soundness TP gap: a short vid a sibling body names stays fail-closed', () => {
    const gap = readPin('tenancy-prior-round-sibling-child-read-tp')
    assert.notEqual(kind(pinFlow(gap)), 'clear')
  })

  const sibTp = readPin('tenancy-sibling-write-slot-round1-same-op-tp')

  it('tenancy-sibling-write-slot-round1-same-op-tp: a write hop on a same-shape sibling create clears', () => {
    assert.equal(sibTp.expected.confirmed, true)
    assert.equal(kind(pinFlow(sibTp)), 'clear')
  })

  it('a write hop stays vetoed without vid’s own same-shape create, or on a capability / swapped slot', () => {
    const issued = 'mint_x>hop:path:3:9093001'
    const reshaped = editing('mint_vid', {
      requestJson: { title: 'kovo_tc_5d2b8f1a7c3e9b4d6a0f2c8e1b7d3a9f', share: 'all' },
    })
    assert.equal(cited(pinFlow(sibTp, reshaped)), issued)
    const otherBody = editing('mint_vid', {
      body: '{"id": 9093002, "title": "kovo_tc_5d2b8f1a7c3e9b4d6a0f2c8e1b7d3a9f", "role": "member"}',
    })
    assert.equal(cited(pinFlow(sibTp, otherBody)), issued)
    assert.equal(
      cited(pinFlow(sibTp, editing('mint_vid', { pathAndQuery: '/api/drafts' }))),
      issued,
    )
    for (const id of [
      'r305-tenancy-sibling-write-slot-capability-field-a195e82a67c8-fp',
      'r305-tenancy-sibling-write-slot-kind-discriminator-swap-639e79f823f0-fp',
      'r305-tenancy-sibling-write-slot-other-op-accept-fp',
    ]) {
      const fp = readPin(id)
      assert.equal(fp.expected.confirmed, false)
      assert.notEqual(kind(pinFlow(fp)), 'clear', id)
    }
  })

  it('R3-05 pin r305-pgi-w111-handle-flow-fp: a sibling create with an extra request argument stays vetoed', () => {
    const pin = readPin('r305-pgi-w111-handle-flow-fp')
    assert.equal(pin.expected.confirmed, false)
    assert.equal(cited(pinFlow(pin)), 'mint_x>hop:path:3:9093001')
    // Non-vacuous: the same run with byte-identical create shapes is the round-1 TP and clears.
    const same = editing('mint_x', {
      requestJson: { title: 'kovo_tc_9e4a1c7b3f5d8a2e6c0b4f9d1a7e3c5b' },
    })
    assert.equal(kind(pinFlow(pin, same)), 'clear')
  })
})

describe('P0 fix-forward parity pin r305-pgi-w111-handle-flow-key-only-value-code-8efdec585ec8-fp on the cone', () => {
  const ID = 'r305-pgi-w111-handle-flow-key-only-value-code-8efdec585ec8-fp'

  it('a non-handle-shaped code served as a JSON value and redeemed key-only vetoes; the twins hold', () => {
    const pin = readPin(ID)
    assert.equal(pin.expected.confirmed, false)
    const carrier = pin.exchanges.find(x => x.id === 'carrier')!
    const code = new URL(carrier.pathAndQuery, ORIGIN).search.slice(1)
    const settings = JSON.parse(pin.exchanges.find(x => x.id === 'settings')!.body) as {
      invite: { code: string }
    }
    assert.equal(settings.invite.code, code)
    const v = pinFlow(pin)
    assert.equal(kind(v), 'issued_handle')
    assert.equal(
      v.kind === 'veto' && v.veto.kind === 'issued_handle' ? v.veto.issuer : null,
      'settings',
    )
    assert.equal(
      v.kind === 'veto' && v.veto.kind === 'issued_handle' ? v.veto.token.token : null,
      code,
    )
    // Non-vacuous: the code-free settings body clears; the upper-case flag served upper-case still vetoes.
    assert.equal(kind(pinFlow(pin, editing('settings', { body: '{"theme":"dark"}' }))), 'clear')
    const upper = (x: PinExchange): PinExchange =>
      x.id === 'settings' || x.id === 'carrier'
        ? {
            ...x,
            body: x.body.replace(code, code.toUpperCase()),
            pathAndQuery: x.pathAndQuery.replace(code, code.toUpperCase()),
          }
        : x
    assert.equal(kind(pinFlow(pin, upper)), 'issued_handle')
  })
})

describe('Independent review pin r305-pgi-w111-handle-flow-key-only-header-code-review-fp on the cone', () => {
  const ID = 'r305-pgi-w111-handle-flow-key-only-header-code-review-fp'

  it('a non-handle-shaped code served only as a response header value and redeemed as a JSON key vetoes', () => {
    const pin = readPin(ID)
    assert.equal(pin.expected.confirmed, false)
    const settings = pin.exchanges.find(x => x.id === 'settings')!
    const code = settings.responseHeaders['x-invite-code']!
    assert.ok(!settings.body.includes(code))
    const v = pinFlow(pin)
    assert.equal(
      v.kind === 'veto' && v.veto.kind === 'issued_handle'
        ? `${v.veto.issuer}>${v.veto.hop}:${v.veto.token.token}`
        : kind(v),
      `settings>carrier:${code}`,
    )
    // Non-vacuous: the header never served clears.
    const quiet = editing('settings', { responseHeaders: { 'content-type': 'application/json' } })
    assert.equal(kind(pinFlow(pin, quiet)), 'clear')
  })
})
