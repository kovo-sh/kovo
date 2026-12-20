// @kernel
/**
 * PGI W1.11 Fix A: `<meta>` metadata labels leave the run-grant composer's issued plane (`issuedOf`).
 *
 *  - Part 1 (WHATWG HTML §4.2.5): a `<meta>` element's `name`, `http-equiv` and `itemprop` value is a metadata label (a
 *    key, like a JSON response object key), never a value the server handed over.
 *  - Part 2 (structural judgment): any other attribute of the SAME `<meta>` start tag whose exact value copies one of its
 *    labels is no handed-over value either. `content` always stays issued, and so does a non-copy attribute.
 *
 * TP isolate: `<meta data-x="description" name="description" content="">` and a probe carrying `{"description": ...}`
 * clear both the anonymous `GET /` minted-value reading (`authority_minted_value_redeemed`) and the third-tenant tie
 * (`authority_outsider_linked`). Rejecting FP twins (R3-05 pin `r305-pgi-w111-fix-a-meta-label-fp` replays the handle-shaped FP #1 / FP #2 here):
 * `<meta name="robots" data-ref="lantern">` and `<meta name="share" content="lantern">` with `?lantern` still veto.
 *
 * Pure, sync, <1s.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { htmlWireValues } from '../src/server/core/http/html-wire-codec.ts'
import type {
  WireAuthCustodyPlane,
  WireBindingHmac,
} from '../src/server/core/ports/kernel-host-ports.ts'
import type { PreRunVaultCustody } from '../src/server/kernel/causal/handle-flow.ts'
import {
  evaluateRunGrantIsolation,
  type GrantShape,
  type RunGrantIsolationInput,
  type RunGrantIsolationVerdict,
} from '../src/server/kernel/causal/run-grant-isolation.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { FactExchange, RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'

const ORIGIN = 'http://127.0.0.1:4100'
const JSON_HEADERS = { 'content-type': 'application/json' }
const HTML_HEADERS = { 'content-type': 'text/html; charset=utf-8' }
const ACCEPT = { accept: 'application/json' }
const CANARY = 'kovo_tc_6d1a9e3c7b5f2a8d4e0c6b2f8a4d1e73'
const DOC = `{"id": "doc_Tq7Lm2Wx9", "title": "${CANARY}"}`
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
type Row = (
  exchangeId: string,
  seq: number,
  over?: Partial<RawFactExchangeInput>,
) => RawFactExchangeInput
const personaHop =
  (persona: string, tenant: string, cookie: string): Row =>
  (exchangeId, seq, over = {}) => ({
    exchangeId,
    seq,
    sentOrder: seq * 4,
    doneOrder: seq * 4 + 1,
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/api/docs/doc_Tq7Lm2Wx9',
    status: 200,
    actorPersona: persona,
    tenant,
    requestHeaders: { ...ACCEPT, cookie: `sid=${cookie}` },
    wireAuthCustody: custodyOf(persona, `h-${cookie}`),
    responseHeaders: JSON_HEADERS,
    responseBody: DOC,
    ...over,
  })
const victim = personaHop('owner_a', 'tenant-a', 'aaa')
const prober = personaHop('member_b', 'tenant-b', 'bbb')
const outsider = personaHop('principal_d', 'tenant-d', 'ddd')
const VAULT: PreRunVaultCustody = {
  kind: 'attested',
  atomsByPersona: new Map([
    ['owner_a', [hmac('h-aaa')]],
    ['member_b', [hmac('h-bbb')]],
    ['principal_d', [hmac('h-ddd')]],
  ]),
}
const NON_GRANT: GrantShape = {
  isEffectiveGrant: 'non_grant',
  bareObjectActionGet: 'not_bare_action_get',
  inertGrantObjectRead: 'not_inert_grant_object_read',
  thirdPartyReach: 'may_reach',
}

type ComposeOver = Partial<Omit<RunGrantIsolationInput, 'probe' | 'anchor' | 'exchanges'>>
function isolate(
  rows: readonly RawFactExchangeInput[],
  over: ComposeOver = {},
): RunGrantIsolationVerdict {
  const all = [...buildEvidenceFactGraph({ exchanges: rows }).exchanges]
  const byId = (id: string): FactExchange => all.find(f => f.exchangeId === id)!
  return evaluateRunGrantIsolation({
    scope: { kind: 'cross_tenant' },
    victimTenant: 'tenant-a',
    runGrantCustody: {
      vault: VAULT,
      identity: {
        kind: 'attested',
        persona: 'member_b',
        identities: new Set(['member.b@example.test', 'tenant-b']),
      },
    },
    hostMinted: new Set([CANARY]),
    probedObjectIds: new Set(['doc_Tq7Lm2Wx9']),
    grantShapeOf: () => NON_GRANT,
    unstampedAxis: 'single_timeline',
    priorRunExchangeIds: new Set(),
    ...over,
    probe: byId('probe'),
    anchor: byId('anchor'),
    exchanges: all.filter(f => f.exchangeId !== 'probe' && f.exchangeId !== 'anchor'),
  })
}
const verdictOf = (v: RunGrantIsolationVerdict): string[] =>
  v.kind === 'isolated' ? v.discharged.map(d => `${d.exchangeId}:${d.discharge}`) : [v.code]
const vetoedBy = (v: RunGrantIsolationVerdict, code: string, id: string, why: string): void => {
  assert.deepEqual(verdictOf(v), [code], why)
  assert.ok(v.kind === 'vetoed' && v.exchangeId === id, `${why}: ${JSON.stringify(v)}`)
}
/**
 * The authority edge cleared every candidate: the probe is isolated, or only the bearer handle-flow cone (run after the
 * edge clears; its own value planes, W1.11 Stream B) vetoes.
 */
const edgeClears = (v: RunGrantIsolationVerdict): void =>
  assert.ok(v.kind === 'isolated' || v.edge === 'handle_flow', JSON.stringify(v))
const html = (body: string): Partial<RawFactExchangeInput> => ({
  responseHeaders: HTML_HEADERS,
  responseBody: `<!doctype html><html><body>${body}</body></html>`,
})

const anonymous: Row = (exchangeId, seq, over = {}) => ({
  exchangeId,
  seq,
  sentOrder: seq * 4,
  doneOrder: seq * 4 + 1,
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: '/',
  status: 200,
  requestHeaders: { accept: 'text/html' },
  responseHeaders: HTML_HEADERS,
  responseBody: '',
  ...over,
})
const head = (meta: string): Partial<RawFactExchangeInput> => ({
  responseHeaders: HTML_HEADERS,
  responseBody: `<!doctype html><html><head>${meta}<title>Home</title></head><body><p>Welcome</p></body></html>`,
})
const TP_META = '<meta data-x="description" name="description" content="">'
/** A probe that carries `description` as a JSON field name (the TP shape). */
const describing: Partial<RawFactExchangeInput> = {
  method: 'POST',
  pathAndQuery: '/api/docs/doc_Tq7Lm2Wx9/view',
  requestHeaders: { ...ACCEPT, ...JSON_HEADERS, cookie: 'sid=bbb' },
  requestBody: '{"description": "x"}',
}
const LANTERN: Partial<RawFactExchangeInput> = { pathAndQuery: '/api/docs/doc_Tq7Lm2Wx9?lantern' }

/** Layer 2: the owner's document (anchor), an anonymous `GET /` serving `meta`, then the probe. */
const minting = (meta: string, probe: Partial<RawFactExchangeInput>) => [
  victim('anchor', 1),
  anonymous('anon_home', 2, head(meta)),
  prober('probe', 3, probe),
]
/** Layer 1: the prober's home page and a third-tenant page (both serve `meta`), the anchor, then the probe. */
const tying = (meta: string, probe: Partial<RawFactExchangeInput>) => [
  prober('b_home', 1, { pathAndQuery: '/app', ...head(meta) }),
  outsider('c_page', 2, { pathAndQuery: '/app/about', ...head(meta) }),
  victim('anchor', 3),
  prober('probe', 4, probe),
]

// ---------------------------------------------------------------------------------------------------------------------

describe('W1.11 Fix A: a `<meta>` label and its same-tag exact copy are no issued value', () => {
  it('codec: every attribute of one start tag shares its `tag` ordinal; the next tag takes the next ordinal', () => {
    const { values } = htmlWireValues(`${TP_META}<meta name="robots" content="noindex">`)
    const tags = values.flatMap(v => (v.kind === 'attribute' ? [`${v.tag}:${v.name}`] : []))
    assert.deepEqual(tags, ['0:data-x', '0:name', '0:content', '1:name', '1:content'])
  })

  it('TP isolate: the anonymous `GET /` meta label is no minted value the probe redeems', () => {
    edgeClears(isolate(minting(TP_META, describing)))
  })

  it('TP isolate: a third-tenant meta label the probe carries as a field name no longer ties it', () => {
    edgeClears(isolate(tying(TP_META, describing)))
  })

  it('every Part 1 label attribute (`name`, `http-equiv`, `itemprop`) and an `itemprop` copy clear', () => {
    for (const meta of [
      '<meta name="description" content="Quarterly reports">',
      '<meta http-equiv="description" content="Quarterly reports">',
      '<meta itemprop="description" content="Quarterly reports">',
      '<meta itemprop="description" data-key="description">',
    ]) {
      edgeClears(isolate(minting(meta, describing)))
      edgeClears(isolate(tying(meta, describing)))
    }
  })

  it('FP #1 rejects: a non-copy `data-*` value of a labelled `<meta>` stays issued', () => {
    const meta = '<meta name="robots" data-ref="lantern">'
    vetoedBy(
      isolate(minting(meta, LANTERN)),
      'authority_minted_value_redeemed',
      'anon_home',
      'FP #1 anon',
    )
    vetoedBy(
      isolate(tying(meta, LANTERN)),
      'authority_outsider_linked',
      'c_page',
      'FP #1 third tenant',
    )
  })

  it('FP #2 rejects: `content` always stays issued', () => {
    const meta = '<meta name="share" content="lantern">'
    vetoedBy(
      isolate(minting(meta, LANTERN)),
      'authority_minted_value_redeemed',
      'anon_home',
      'FP #2 anon',
    )
    vetoedBy(
      isolate(tying(meta, LANTERN)),
      'authority_outsider_linked',
      'c_page',
      'FP #2 third tenant',
    )
  })

  it('rejecting twins: a label value `content` repeats, a copy on another tag, a non-meta `name`, a case-folded copy', () => {
    const twins: readonly (readonly [string, string, Partial<RawFactExchangeInput>])[] = [
      ['content repeats the label', '<meta name="lantern" content="lantern">', LANTERN],
      [
        'copy on another meta tag',
        '<meta name="lantern"><meta data-ref="lantern" name="noindex">',
        LANTERN,
      ],
      [
        'copy on a later tag',
        '<meta name="lantern"><link rel="preload" data-ref="lantern">',
        LANTERN,
      ],
      ['non-meta name attribute', '<a name="lantern" href="/app">Home</a>', LANTERN],
      ['case-folded copy', '<meta name="Lantern" data-ref="lantern">', LANTERN],
    ]
    for (const [why, meta, probe] of twins)
      vetoedBy(isolate(minting(meta, probe)), 'authority_minted_value_redeemed', 'anon_home', why)
  })
})

interface PinExchange {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly status: number
  readonly body: string
  readonly responseHeaders: Record<string, string>
  readonly requestJson?: unknown
}
interface Pin {
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly exchanges: readonly PinExchange[]
  readonly tenancyPin: { readonly hostOrder: Record<string, readonly [number, number]> }
}
const readPin = (id: string): { pin: Pin; signature: string } => {
  const read = <T>(dir: string): T =>
    JSON.parse(readFileSync(join(import.meta.dirname, 'parity', dir, `${id}.json`), 'utf8')) as T
  return {
    pin: read<Pin>('corpus'),
    signature: read<{ signature: string }>('pin-signatures').signature,
  }
}
const pinRow = (
  pin: Pin,
  id: string,
  actor: Row,
  as: string,
  over: Partial<RawFactExchangeInput> = {},
) => {
  const e = pin.exchanges.find(x => x.id === id)!
  const [sent, done] = pin.tenancyPin.hostOrder[id]!
  const body = e.requestJson === undefined ? {} : { requestBody: JSON.stringify(e.requestJson) }
  const base = actor(as, done)
  return actor(as, done, {
    ...body,
    requestHeaders: {
      ...base.requestHeaders,
      ...(e.requestJson === undefined ? {} : JSON_HEADERS),
    },
    sentOrder: sent,
    doneOrder: done,
    method: e.method,
    pathAndQuery: e.pathAndQuery,
    status: e.status,
    responseHeaders: e.responseHeaders,
    responseBody: e.body,
    ...over,
  })
}

describe('W1.11 Fix A R3-05 pin', () => {
  it('r305-pgi-w111-fix-a-meta-label-fp: a non-copy meta attribute or meta content the probe redeems rejects', () => {
    const { pin, signature } = readPin('r305-pgi-w111-fix-a-meta-label-fp')
    assert.equal(pin.expected.confirmed, false)
    assert.equal(signature, 'tenancy_canary/intervening_share_or_grant')
    assert.ok(pin.covers.files.includes('src/server/kernel/causal/run-grant-isolation.ts'))
    const page = pin.exchanges.find(e => e.id === 'c_page')!.body
    const TOK = 'shr_Lm4Pq8Zr2'
    const FP1 = `<meta name="robots" data-ref="${TOK}">`
    assert.ok(page.includes(FP1))
    const rows = (body?: string) => [
      pinRow(pin, 'entitled', victim, 'anchor'),
      pinRow(pin, 'c_page', outsider, 'c_page', body === undefined ? {} : { responseBody: body }),
      pinRow(pin, 'prb', prober, 'probe'),
    ]
    vetoedBy(isolate(rows()), 'authority_minted_value_redeemed', 'c_page', 'FP #1 pin')
    const fp2 = page.replace(FP1, `<meta name="share" content="${TOK}">`)
    vetoedBy(isolate(rows(fp2)), 'authority_minted_value_redeemed', 'c_page', 'FP #2 pin twin')
    // Clean twin (one wire fact): the `robots` label becomes the token, so `data-ref` is its same-tag exact copy.
    edgeClears(isolate(rows(page.replace(FP1, `<meta name="${TOK}" data-ref="${TOK}">`))))
  })
})
