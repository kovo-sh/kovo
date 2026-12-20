// @kernel
/**
 * PGI W1.11 Stream A: the causal authority edge over real sealed fact exchanges (`evaluateRunGrantIsolation`).
 *
 *  B. (pgt-cdf6c7a9d4) the composer's issued plane drops a WAI-ARIA 1.2 enumerated token (`true | false | mixed |
 *     undefined`, exactly as stored) of an HTML response's `aria-*` attribute: an `aria-expanded="false"` button is
 *     accessibility markup, never a value the server handed over, so it neither mints a value the probe redeems nor
 *     ties a third tenant to the prober. Rejecting clean twins differ in one wire fact and still veto: the same token as
 *     a JSON value, under a non-ARIA attribute or in another casing, and a non-enumerated `aria-*` token
 *     (`aria-controls="shr_Vq7Nm3Kx8"`; R3-05 pin `r305-pgi-w111-authority-edge-fp` replays here).
 *  A. (pgt-fc153ddde7) `outsiderLink`'s issue reading reads the probe's `redeemPlane` (prober hops stay on
 *     `relayPlane`). `redeemPlane` is the whole relay plane (pmr-fcda2441c082 reverted the W1.10 schema-word floor after
 *     the W1.11 ruling's base): no value-shape exemption. W1.11 Fix A then drops a `<meta>` label from the issued plane
 *     (issuer-side), so a third tenant's `<meta name="description">` the probe carries as a JSON field name no longer
 *     ties it, while a `<meta>` `content` value still does.
 *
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

// ---------------------------------------------------------------------------------------------------------------------

describe('W1.11 (B) a WAI-ARIA enumerated `aria-*` token is no issued value (pgt-cdf6c7a9d4)', () => {
  const ARIA_UI =
    '<button aria-haspopup="true" aria-expanded="false" aria-checked="mixed" aria-hidden="undefined">Share</button>'
  // The probe presents every enumerated token as a query value (a filter form the prober submitted).
  const PROBE_PATH =
    '/api/docs/doc_Tq7Lm2Wx9?a=true&b=false&c=mixed&d=undefined&e=False&ref=tok_9x8y7z'
  /** A pre-anchor owner page, the owner's document (anchor), then the cross-tenant probe. */
  const minting = (page: string) => [
    victim('ui', 1, { pathAndQuery: '/app/docs', ...html(page) }),
    victim('anchor', 2),
    prober('probe', 3, { pathAndQuery: PROBE_PATH }),
  ]

  it('minted-value redemption: an owner page issuing only ARIA state tokens mints nothing the probe redeems', () => {
    edgeClears(isolate(minting(ARIA_UI)))
  })

  it('rejecting twins: the same token as JSON, under a non-ARIA attribute, in another casing, or a free aria token', () => {
    const twins: readonly (readonly [string, RawFactExchangeInput[]])[] = [
      [
        'JSON value',
        [
          victim('ui', 1, {
            pathAndQuery: '/app/docs',
            responseBody: '{"menu": {"expanded": false}}',
          }),
          victim('anchor', 2),
          prober('probe', 3, { pathAndQuery: PROBE_PATH }),
        ],
      ],
      ['non-ARIA attribute', minting('<button data-expanded="false">Share</button>')],
      ['ARIA attribute, other casing', minting('<button aria-expanded="False">Share</button>')],
      ['ARIA attribute, a free token', minting('<button aria-label="tok_9x8y7z">Share</button>')],
    ]
    for (const [why, rows] of twins)
      vetoedBy(isolate(rows), 'authority_minted_value_redeemed', 'ui', why)
  })

  /** The prober's own page, a third-tenant settings read, the owner's document (anchor), then the probe. */
  const tying = (page: Partial<RawFactExchangeInput>, thirdQuery = 'notify=true') => [
    victim('anchor', 1),
    prober('b_page', 2, { pathAndQuery: '/app/menu', ...page }),
    outsider('c_pref', 3, {
      pathAndQuery: `/api/prefs?${thirdQuery}`,
      responseBody: '{"status": "saved"}',
    }),
    prober('probe', 4),
  ]

  it('outsider request reading: a prober page `aria-expanded="true"` never ties a third tenant sending `true`', () => {
    assert.deepEqual(verdictOf(isolate(tying(html('<a aria-expanded="true">Menu</a>')))), [
      'c_pref:inert_safe_read',
    ])
  })

  it('rejecting twins: a JSON `true` or a free `aria-*` token issued to the prober still ties the third tenant', () => {
    const json = tying({ responseBody: '{"menu": {"open": true}}' })
    vetoedBy(isolate(json), 'authority_outsider_linked', 'c_pref', 'JSON true')
    const free = tying(html('<a aria-label="tok_9x8y7z">Menu</a>'), 'ref=tok_9x8y7z')
    vetoedBy(isolate(free), 'authority_outsider_linked', 'c_pref', 'free aria token')
  })
})

describe('W1.11 (A) `outsiderLink` reads the probe redemption plane, never a value-shape floor (pgt-fc153ddde7)', () => {
  /** The prober's home page, a third-tenant page (both carry `meta`), the anchor, then a probe sending JSON `body`. */
  const shared = (meta: string, body: string) => [
    prober('b_home', 1, {
      pathAndQuery: '/app',
      ...html(`<meta name="${meta}" content="Quarterly reports">`),
    }),
    outsider('c_page', 2, {
      pathAndQuery: '/app/about',
      ...html(`<meta name="${meta}" content="Quarterly reports">`),
    }),
    victim('anchor', 3),
    prober('probe', 4, {
      method: 'POST',
      pathAndQuery: '/api/docs/doc_Tq7Lm2Wx9/view',
      requestHeaders: { ...ACCEPT, ...JSON_HEADERS, cookie: 'sid=bbb' },
      requestBody: body,
    }),
  ]

  it('W1.11 Fix A: a `<meta name>` label the probe carries as a JSON field name no longer ties the third tenant', () => {
    // pmr-fcda2441c082: decoder readings only ever add vetoes, so `description` stays on the redemption plane. The fix
    // is issuer-side: a `<meta>` label is a metadata key (like a JSON response key), never an issued value, whatever its
    // shape (`tests/pgi-w111-fix-a-meta-label.test.ts`).
    edgeClears(isolate(shared('description', '{"description": "x"}')))
    edgeClears(isolate(shared('shr_Vq7Nm3Kx8', '{"shr_Vq7Nm3Kx8": "x"}')))
  })

  it('rejecting twin: a `<meta>` `content` value the probe carries as a JSON field name still ties the third tenant', () => {
    const content = isolate(shared('description', '{"Quarterly reports": "x"}'))
    vetoedBy(content, 'authority_outsider_linked', 'c_page', '`content` stays issued')
  })

  it('clean twin: a `<meta name>` the probe never presents is no tie', () => {
    assert.deepEqual(verdictOf(isolate(shared('description', '{"note": "x"}'))), [
      'c_page:residual_heuristic_debt',
    ])
  })
})

// ---------------------------------------------------------------------------------------------------------------------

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

describe('W1.11 R3-05 pin', () => {
  it('r305-pgi-w111-authority-edge-fp: a free `aria-*` token a third tenant issued and the probe redeems rejects', () => {
    const { pin, signature } = readPin('r305-pgi-w111-authority-edge-fp')
    assert.equal(pin.expected.confirmed, false)
    assert.equal(signature, 'tenancy_canary/intervening_share_or_grant')
    assert.ok(pin.covers.files.includes('src/server/kernel/causal/run-grant-isolation.ts'))
    const page = pin.exchanges.find(e => e.id === 'c_page')!.body
    assert.ok(
      page.includes('aria-expanded="false"') && page.includes('aria-controls="shr_Vq7Nm3Kx8"'),
    )
    const rows = (body?: string) => [
      pinRow(pin, 'entitled', victim, 'anchor'),
      pinRow(pin, 'c_page', outsider, 'c_page', body === undefined ? {} : { responseBody: body }),
      pinRow(pin, 'prb', prober, 'probe'),
    ]
    const over: ComposeOver = {
      hostMinted: new Set([CANARY]),
      probedObjectIds: new Set(['doc_Tq7Lm2Wx9']),
    }
    vetoedBy(isolate(rows(), over), 'authority_minted_value_redeemed', 'c_page', 'pin')
    // Clean twin (one wire fact): without the free `aria-controls` token the page carries only ARIA state tokens.
    edgeClears(isolate(rows(page.replace(' aria-controls="shr_Vq7Nm3Kx8"', '')), over))
  })
})
