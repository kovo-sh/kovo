/**
 * @kernel
 * PGI W1.10 Stream B (R3-05 confirmation kernel): the issued hay of the bearer handle-flow cone (`causal/handle-flow.ts`
 * over `causal/handle-flow-issuer-args.ts`) on real sealed fact projections. Each ruling item pins the clean read it
 * stops vetoing beside rejecting twins that differ in one wire fact:
 *  1. a `Date` / `Expires` / `Last-Modified` / `Retry-After` response header whose whole value is a strict RFC 9110
 *     HTTP-date issues nothing (`pgt-aec3c0fcf8`: `Date: ... 2026` tied the probe's `"19 December 2026"`), while a
 *     non-grammatical value of those fields (a token, delay-seconds, a wrong weekday) and every other header (`Age`,
 *     `Content-Length`) stay issued;
 *  2. a plain (non-handle-shaped) word matches issuer response values only (`permissions` as a JSON key no longer
 *     ties a probe value), while a plain word in an issuer value and a handle-shaped JSON key stay issued.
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
  type UnstampedAxis,
} from '../src/server/kernel/causal/handle-flow.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { FactExchange, RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'

const ORIGIN = 'http://127.0.0.1:4190'
const JSON_HEADERS = { 'content-type': 'application/json' }
const DOC = 'doc_4Tm8Qx2Rk'
const DOC_PATH = `/api/docs/${DOC}`
/** A handle-shaped reference (kernel-clean-wire-refusal.test.ts `REF`). */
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

type Over = Partial<RawFactExchangeInput> & { readonly unstamped?: boolean }

/** One exchange at tick `seq` (host span `[4*seq, 4*seq + 1]`; `unstamped`: no host span). */
const hop = (exchangeId: string, seq: number, over: Over = {}): RawFactExchangeInput => {
  const { unstamped, ...rest } = over
  return {
    exchangeId,
    seq,
    ...(unstamped === true ? {} : { sentOrder: seq * 4, doneOrder: seq * 4 + 1 }),
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: DOC_PATH,
    status: 200,
    requestHeaders: {},
    responseHeaders: JSON_HEADERS,
    responseBody: '{"ok":true}',
    ...rest,
  }
}

/** A hop of `persona` (tenant `tenant`) whose sole cookie is its own pre-run vault atom `h-<cookie>`. */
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

/** The victim's create (the R2 subject anchor: it issues the probed id). */
const anchor = victim('anchor', 1, {
  method: 'POST',
  pathAndQuery: '/api/docs',
  status: 201,
  requestHeaders: JSON_HEADERS,
  requestBody: `{"title":"${CANARY}"}`,
  responseBody: `{"id":"${DOC}","title":"${CANARY}"}`,
})
const probe = (seq: number, over: Over = {}) =>
  prober('probe', seq, { responseBody: `{"id":"${DOC}","title":"${CANARY}"}`, ...over })

interface FlowOpts {
  readonly probedObjectIds?: readonly string[]
  readonly unstampedAxis?: UnstampedAxis
  readonly hostMinted?: readonly string[]
}

const facts = (raw: readonly RawFactExchangeInput[]): FactExchange[] => [
  ...buildEvidenceFactGraph({ exchanges: raw }).exchanges,
]

/** The cone of exchange `probe` over the rest of `raw`, with `anchor` (when present) as the R2 subject. */
function flow(raw: readonly RawFactExchangeInput[], opts: FlowOpts = {}): HandleFlowVerdict {
  const all = facts(raw)
  const p = all.find(f => f.exchangeId === 'probe')!
  return traceCausalHandleFlow({
    probe: p,
    victimTenant: 'tenant-b',
    exchanges: all.filter(f => f !== p),
    vault: VAULT,
    unstampedAxis: opts.unstampedAxis ?? 'none',
    subject: {
      anchor: all.find(f => f.exchangeId === 'anchor') ?? p,
      probedObjectIds: new Set(opts.probedObjectIds ?? [DOC]),
    },
    hostMinted: new Set(opts.hostMinted ?? [CANARY]),
  })
}
const kind = (v: HandleFlowVerdict): string => (v.kind === 'clear' ? 'clear' : v.veto.kind)
const cited = (v: HandleFlowVerdict): string | null =>
  v.kind === 'veto' && (v.veto.kind === 'issued_handle' || v.veto.kind === 'blind_issuer')
    ? `${v.veto.issuer}>${v.veto.hop}:${v.veto.token.plane}:${v.veto.token.key}:${v.veto.token.token}`
    : null

/** A tenant-b exchange before the probe: a 200 read whose response carries `headers` and `body`. */
const issuer = (headers: Readonly<Record<string, string>>, body = '{"ok":true}') =>
  victim('issuer', 2, {
    pathAndQuery: '/api/settings',
    responseHeaders: { ...JSON_HEADERS, ...headers },
    responseBody: body,
  })
/** The probe read sending `body` as its JSON request body. */
const probeSending = (body: string) =>
  probe(3, { method: 'POST', requestHeaders: JSON_HEADERS, requestBody: body })
/** A prober-side 200 hop presenting `pathAndQuery` (an opaque success: a redeemer of whatever it carries). */
const carrier = (pathAndQuery: string) =>
  prober('carrier', 3, { pathAndQuery, responseBody: '{"ok":true}' })

const DATED = '{"date":"19 December 2026"}'
const IMF = 'Sat, 19 Dec 2026 12:00:00 GMT'

describe('W1.10 item 1: a strict RFC 9110 HTTP-date header issues nothing', () => {
  it('pgt-aec3c0fcf8: a Date stamp no longer ties the year in the probe body', () => {
    assert.equal(kind(flow([anchor, issuer({ date: IMF }), probeSending(DATED)])), 'clear')
  })

  it('every HTTP-date form clears on each date field', () => {
    const forms = [
      IMF,
      'Saturday, 19-Dec-26 12:00:00 GMT',
      'Sat Dec 19 12:00:00 2026',
      'Sat Dec  5 12:00:00 2026',
    ]
    for (const field of ['date', 'expires', 'last-modified', 'retry-after'])
      for (const value of forms)
        assert.equal(
          kind(flow([anchor, issuer({ [field]: value }), probeSending(DATED)])),
          'clear',
          `${field}: ${value}`,
        )
  })

  it('a non-grammatical date field value stays issued (fail closed)', () => {
    const near = [
      'Fri, 19 Dec 2026 12:00:00 GMT', // wrong weekday
      'Sat, 19 Dec 2026 12:00:00 UTC', // not GMT
      'Sat, 19 Dec 2026 24:00:00 GMT', // no hour 24
      'sat, 19 Dec 2026 12:00:00 GMT', // case-sensitive day-name
      'Sat, 19 Dec 2026 12:00 GMT', // no seconds
      'Sat, 19 Dec 2026 12:00:00 GMT x', // trailing text
      '19 Dec 2026', // bare date
    ]
    for (const value of near)
      assert.equal(
        cited(flow([anchor, issuer({ date: value }), probeSending(DATED)])),
        'issuer>probe:request_body:json:/date:2026',
        value,
      )
    assert.equal(
      kind(flow([anchor, issuer({ date: 'Mon, 29 Feb 2027 12:00:00 GMT' }), probeSending(DATED)])),
      'clear',
      'no 2026 in the hay: the twin is non-vacuous',
    )
  })

  it('a capability token or delay-seconds in Date / Expires / Retry-After still vetoes', () => {
    for (const field of ['date', 'expires', 'retry-after'])
      assert.equal(
        cited(
          flow([anchor, issuer({ [field]: REF }), carrier(`/api/lookup?ref=${REF}`), probe(4)]),
        ),
        `issuer>carrier:query:ref:${REF}`,
        field,
      )
    assert.equal(
      cited(flow([anchor, issuer({ 'retry-after': '86400' }), probeSending('{"ttl":"86400"}')])),
      'issuer>probe:request_body:json:/ttl:86400',
    )
  })

  it('other headers (Age, Content-Length, an unregistered date header) keep their values issued', () => {
    for (const field of ['age', 'x-date'])
      assert.equal(
        cited(
          flow([
            anchor,
            issuer({ [field]: field === 'x-date' ? IMF : '2026' }),
            probeSending(DATED),
          ]),
        ),
        'issuer>probe:request_body:json:/date:2026',
        field,
      )
    // A `Content-Length` the sealed body does not match blinds the issuer: still a veto, never a clear.
    assert.notEqual(
      kind(flow([anchor, issuer({ 'content-length': '2026' }), probeSending(DATED)])),
      'clear',
    )
  })
})

describe('W1.10 item 2: a plain word matches issuer response values only', () => {
  const SCOPE = '{"scope":"permissions"}'

  it('r305-p0fv-inert-read-json-punctuation-plain-words-tp: a JSON key no longer ties a plain probe value', () => {
    assert.equal(
      kind(flow([anchor, issuer({}, '{"permissions":["read"]}'), probeSending(SCOPE)])),
      'clear',
    )
  })

  it('a plain word in an issuer response value still vetoes', () => {
    assert.equal(
      cited(flow([anchor, issuer({}, '{"granted":"permissions"}'), probeSending(SCOPE)])),
      'issuer>probe:request_body:json:/scope:permissions',
    )
  })

  it('a handle-shaped token served only as an issuer JSON key still vetoes', () => {
    assert.equal(
      cited(
        flow([anchor, issuer({}, `{"${REF}":true}`), carrier(`/api/lookup?ref=${REF}`), probe(4)]),
      ),
      `issuer>carrier:query:ref:${REF}`,
    )
  })
})

describe('W1.10 R3-05 parity pin r305-pgi-w110-handle-flow-fp on the cone', () => {
  it('a non-date Expires token the prober redeemed vetoes; the Date stamp alone issues nothing', () => {
    const id = 'r305-pgi-w110-handle-flow-fp'
    const pin = JSON.parse(
      readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${id}.json`), 'utf8'),
    ) as {
      expected: { confirmed: boolean }
      covers: { files: string[] }
      exchanges: {
        id: string
        method: string
        pathAndQuery: string
        status: number
        body: string
        responseHeaders: Record<string, string>
      }[]
    }
    assert.equal(pin.expected.confirmed, false)
    assert.ok(pin.covers.files.includes('src/server/kernel/causal/handle-flow-issuer-args.ts'))
    const ex = (x: string) => pin.exchanges.find(e => e.id === x)!
    const wire = (x: string): Over => ({
      method: ex(x).method,
      pathAndQuery: ex(x).pathAndQuery,
      status: ex(x).status,
      responseHeaders: ex(x).responseHeaders,
      responseBody: ex(x).body,
    })
    const docId = JSON.parse(ex('setup').body).id as string
    const token = new URL(ex('carrier').pathAndQuery, ORIGIN).searchParams.get('token')!
    assert.equal(ex('settings').responseHeaders.expires, token)
    const run = (headers: Record<string, string>) => [
      victim('anchor', 1, { ...wire('setup'), requestHeaders: JSON_HEADERS, requestBody: '{}' }),
      victim('settings', 2, { ...wire('settings'), responseHeaders: headers }),
      prober('carrier', 3, wire('carrier')),
      prober('probe', 4, wire('prb')),
    ]
    const opts = { probedObjectIds: [docId] }
    const served = ex('settings').responseHeaders
    assert.equal(cited(flow(run(served), opts)), `settings>carrier:query:token:${token}`)
    // Clean twin: drop the token-carrying `Expires`; the strict `Date` stamp left issues nothing the prober presented.
    const { expires: _expires, ...dateOnly } = served
    assert.equal(kind(flow(run(dateOnly), opts)), 'clear')
  })
})
