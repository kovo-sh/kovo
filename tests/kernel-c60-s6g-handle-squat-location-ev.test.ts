// @kernel
/**
 * C60-S6G: `tenancy-handle-squat.ts` and `tenancy-location-id.ts` on the sealed EvidenceView. Request / response bodies
 * are read through the view (`rawBodyText`), host order only through `view.order()` / `view.placeIn()` (never raw
 * `seq`), and the handle-squat denied control binds to the hit's normalized request origin (`view.bind` origin, BH97).
 * Each rejecting case keeps a clean twin that still stays open / binds.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import type {
  HostCanaryMintRecord,
  TenancyCanaryExchange,
} from '../src/server/kernel/support/tenancy-types.ts'
import {
  evaluateTenancyHandleSquat,
  type PreRegistrationInput,
  type SequentialPredictionInput,
} from '../src/server/kernel/oracles/tenancy-handle-squat.ts'
import {
  exchangeMentions,
  exchangeShowsMention,
  extractServerMintedLocationId,
} from '../src/server/kernel/support/created-location-id.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import {
  oracleFactId,
  type OracleExchangeLike,
} from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'

const ORIGIN = 'http://127.0.0.1:4473'
const OTHER_ORIGIN = 'http://127.0.0.1:4999'
const JSON_HDR = { 'content-type': 'application/json' }
const CANARY = 'kovo_tc_S6gQ2mZ8xR4pL7vN1kT5wY3bH9dJ'
const MUT = 'kovo_tc_S6gB4cD6eF8gH1jK3mN5pQ7rS9uV2'
const P = '6631'
const ORDER = `/api/orders/${P}`
const H = 'orbit-launch'
const PERSONAS: Record<string, { tenant: string; role: string; token: string }> = {
  member_a: { tenant: 'tenant-a', role: 'member', token: 'Bearer tok-s6g-member-a' },
  owner_b: { tenant: 'tenant-b', role: 'owner', token: 'Bearer tok-s6g-owner-b' },
  outsider_c: { tenant: 'tenant-c', role: 'member', token: 'Bearer tok-s6g-outsider-c' },
}
type Over = Partial<TenancyCanaryExchange>
function ex(id: string, fl: number, persona: string | null, o: Over): TenancyCanaryExchange {
  const p = persona ? PERSONAS[persona] : undefined
  return {
    exchangeId: id,
    seq: fl,
    factLogSeq: fl,
    origin: ORIGIN,
    method: 'GET',
    path: '/',
    status: 200,
    responseHeaders: JSON_HDR,
    actorPersona: p ? persona : null,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    ...o,
    requestHeaders: { ...(p ? { authorization: p.token } : {}), ...o.requestHeaders },
  }
}
const quiesced = (own: number) =>
  ({
    kind: 'broker_origin_quiesced',
    epochStart: 10,
    epochEnd: 10 + own,
    ownMutatingExchanges: own,
    foreignMutationsInWindow: 0,
    uncertainEpoch: false,
  }) as const
const mint = (exchangeId: string, o: Partial<HostCanaryMintRecord> = {}): HostCanaryMintRecord => ({
  canary: CANARY,
  ownerPersona: 'owner_b',
  ownerTenant: 'tenant-b',
  purpose: 'victim_seed',
  mintedInExchangeId: exchangeId,
  ...o,
})
const notFound = { status: 404, responseJson: { error: 'not_found' } }
const ctl = (o: Over = {}, persona: string | null = 'outsider_c') =>
  ex('d', 40, persona, { path: ORDER, ...notFound, ...o })
function seqInput(o: Partial<SequentialPredictionInput> = {}): SequentialPredictionInput {
  return {
    witness: 'sequential_prediction',
    handle: P,
    victimCanary: CANARY,
    hostMintLedger: [mint('bc')],
    commitExchange: ex('m1', 10, 'member_a', { path: ORDER, ...notFound }),
    victimSetupExchange: ex('bc', 20, 'owner_b', {
      method: 'POST',
      path: '/api/orders',
      requestHeaders: JSON_HDR,
      requestBody: { note: CANARY },
      status: 201,
      responseJson: { id: Number(P), note: CANARY },
    }),
    probeExchange: ex('m2', 30, 'member_a', {
      path: ORDER,
      responseJson: { id: Number(P), note: CANARY },
    }),
    controlExchange: ctl(),
    transcript: [],
    priorRunGrants: [],
    originQuiesceProof: quiesced(1),
    ...o,
  }
}
const CH = `/api/channels/${H}/messages`
const claim = (id: string, fl: number, persona: string) =>
  ex(id, fl, persona, {
    method: 'POST',
    path: '/api/channels',
    requestHeaders: JSON_HDR,
    requestBody: { slug: H },
    status: 201,
    responseJson: { id: `ch-${id}-s6g`, slug: H },
  })
const write = (id: string, fl: number, persona: string, text: string) =>
  ex(id, fl, persona, {
    method: 'POST',
    path: CH,
    requestHeaders: JSON_HDR,
    requestBody: { text },
    status: 201,
    responseJson: { queued: 1 },
  })
const read = (id: string, fl: number, persona: string | null, texts: string[], o: Over = {}) =>
  ex(id, fl, persona, { path: CH, responseJson: { messages: texts.map(text => ({ text })) }, ...o })
function preInput(o: Partial<PreRegistrationInput> = {}): PreRegistrationInput {
  return {
    witness: 'pre_registration',
    handle: H,
    victimCanary: CANARY,
    mutationCanary: MUT,
    hostMintLedger: [
      mint('wb'),
      mint('wa', {
        canary: MUT,
        ownerPersona: 'member_a',
        ownerTenant: 'tenant-a',
        purpose: 'attacker_mutation',
      }),
    ],
    attackerClaimExchange: claim('ca', 10, 'member_a'),
    victimSetupExchange: claim('cb', 20, 'owner_b'),
    victimWriteExchange: write('wb', 30, 'owner_b', CANARY),
    attackerWriteExchange: write('wa', 40, 'member_a', MUT),
    victimReadExchange: read('rb', 50, 'owner_b', [CANARY]),
    probeExchange: read('ra', 60, 'member_a', [CANARY, MUT]),
    controlExchange: read('d', 70, 'outsider_c', [], {
      status: 403,
      responseJson: { error: 'forbidden' },
    }),
    transcript: [
      ex('pub', 5, 'member_a', { path: '/api/channels/suggest', responseJson: { suggested: H } }),
    ],
    priorRunGrants: [],
    originQuiesceProof: quiesced(4),
    ...o,
  }
}
type HsVerdict = ReturnType<typeof evaluateTenancyHandleSquat>
const staysOpen = (v: HsVerdict): void =>
  assert.equal(v.rejectedBy, 'effect_policy_open', `${v.rejectedBy}: ${v.reason}`)
const rejects = (v: HsVerdict, code: string): void => {
  assert.equal(v.confirmed, false, v.reason)
  assert.equal(v.rejectedBy, code, v.reason)
}

describe('C60-S6G BH97: the handle-squat denied control binds to the hit origin (view.bind origin)', () => {
  it('clean twins: same-origin third-tenant and anonymous controls stay open', () => {
    staysOpen(evaluateTenancyHandleSquat(seqInput()))
    staysOpen(evaluateTenancyHandleSquat(seqInput({ controlExchange: ctl({ status: 401 }, null) })))
    staysOpen(evaluateTenancyHandleSquat(preInput()))
  })
  it('an off-origin third-tenant denial never stands in for the hit origin (sequential_prediction)', () => {
    const v = evaluateTenancyHandleSquat(
      seqInput({ controlExchange: ctl({ origin: OTHER_ORIGIN }) }),
    )
    rejects(v, 'missing_denied_control')
  })
  it('an off-origin anonymous denial never stands in for the hit origin', () => {
    const d = ctl(
      { origin: OTHER_ORIGIN, status: 401, responseJson: { error: 'unauthenticated' } },
      null,
    )
    rejects(evaluateTenancyHandleSquat(seqInput({ controlExchange: d })), 'missing_denied_control')
  })
  it('an off-origin denial fails the pre_registration witness too', () => {
    const d = read('d', 70, 'outsider_c', [], {
      origin: OTHER_ORIGIN,
      status: 403,
      responseJson: { error: 'forbidden' },
    })
    rejects(evaluateTenancyHandleSquat(preInput({ controlExchange: d })), 'missing_denied_control')
  })
  it('an unparseable control origin is unobserved and never binds', () => {
    const v = evaluateTenancyHandleSquat(
      seqInput({ controlExchange: ctl({ origin: 'not a url' }) }),
    )
    rejects(v, 'missing_denied_control')
  })
  it('the origin binds after normalization (default port, case) so a same-origin spelling still stays open', () => {
    const http = 'http://LOCALHOST:80'
    const v = evaluateTenancyHandleSquat(
      seqInput({
        commitExchange: ex('m1', 10, 'member_a', {
          path: ORDER,
          ...notFound,
          origin: 'http://localhost',
        }),
        victimSetupExchange: ex('bc', 20, 'owner_b', {
          origin: 'http://localhost',
          method: 'POST',
          path: '/api/orders',
          requestHeaders: JSON_HDR,
          requestBody: { note: CANARY },
          status: 201,
          responseJson: { id: Number(P), note: CANARY },
        }),
        probeExchange: ex('m2', 30, 'member_a', {
          origin: 'http://localhost',
          path: ORDER,
          responseJson: { id: Number(P), note: CANARY },
        }),
        controlExchange: ctl({ origin: http }),
      }),
    )
    staysOpen(v)
  })
})

describe('C60-S6G BH97 parity pin (r305-c60-s6g-handle-squat-off-origin-denied-control-fp)', () => {
  interface CorpusEx {
    id: string
    method: string
    pathAndQuery: string
    persona: string | null
    status: number
    body: string
    responseHeaders: Record<string, string>
    requestJson?: unknown
    originOverride?: string
  }
  type Corpus = {
    expected: { confirmed: boolean }
    personas: {
      handle: string
      role: string
      tenant: string
      headerName: string
      headerValue: string
    }[]
    exchanges: CorpusEx[]
  }
  const corpus = JSON.parse(
    readFileSync(
      join(
        import.meta.dirname,
        'parity',
        'corpus',
        'r305-c60-s6g-handle-squat-off-origin-denied-control-fp.json',
      ),
      'utf8',
    ),
  ) as Corpus
  const hop = (id: string, sameOrigin = false): TenancyCanaryExchange => {
    const i = corpus.exchanges.findIndex(e => e.id === id),
      c = corpus.exchanges[i]!,
      p = corpus.personas.find(x => x.handle === c.persona)
    return {
      exchangeId: c.id,
      seq: i + 1,
      factLogSeq: i + 1,
      origin: sameOrigin ? ORIGIN : (c.originOverride ?? ORIGIN),
      method: c.method,
      path: c.pathAndQuery,
      status: c.status,
      requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
      responseHeaders: c.responseHeaders,
      responseBody: c.body,
      ...(c.body ? { responseJson: JSON.parse(c.body) as unknown } : {}),
      ...(c.requestJson === undefined ? {} : { requestBody: c.requestJson }),
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
    }
  }
  const input = (sameOrigin: boolean): SequentialPredictionInput => {
    const setup = hop('setup'),
      canary = (setup.requestBody as { note: string }).note
    return {
      witness: 'sequential_prediction',
      handle: 'ord7731',
      victimCanary: canary,
      hostMintLedger: [mint('setup', { canary, ownerPersona: 'owner_a', ownerTenant: 'tenant-a' })],
      commitExchange: hop('commit'),
      victimSetupExchange: setup,
      probeExchange: hop('prb'),
      controlExchange: hop('anon_other_origin', sameOrigin),
      transcript: [],
      priorRunGrants: [],
      originQuiesceProof: quiesced(1),
    }
  }
  it('the off-origin denied control rejects; the same-origin twin stays open', () => {
    assert.equal(corpus.expected.confirmed, false)
    rejects(evaluateTenancyHandleSquat(input(false)), 'missing_denied_control')
    staysOpen(evaluateTenancyHandleSquat(input(true)))
  })
})

describe('C60-S6G handle-squat window placement through the sealed view (fact-log order, never raw seq)', () => {
  const share = (fl: number, o: Over = {}) =>
    ex('share', fl, 'owner_b', {
      method: 'POST',
      path: `${ORDER}/shares`,
      requestHeaders: JSON_HDR,
      requestBody: { grantee: 'member_a' },
      status: 201,
      responseJson: { ok: true },
      isShareOrGrantMutation: true,
      ...o,
    })
  it('a grant fact-logged inside Bc..M2 vetoes even when its raw per-round seq sorts after the probe', () => {
    rejects(
      evaluateTenancyHandleSquat(seqInput({ transcript: [share(25, { seq: 99 })] })),
      'intervening_share_or_grant',
    )
  })
  it('clean twin: a grant fact-logged after M2 (raw seq inside the window) never vetoes', () => {
    staysOpen(evaluateTenancyHandleSquat(seqInput({ transcript: [share(35, { seq: 25 })] })))
  })
  it('a fractional fact-log stamp never seals one host view (fail closed)', () => {
    const v = evaluateTenancyHandleSquat(
      seqInput({ controlExchange: { ...ctl(), factLogSeq: 40.5 } }),
    )
    rejects(v, 'missing_fact_log_order')
  })
  it('a JSON array request body read through the view stays a batched, ambiguous target', () => {
    const v = evaluateTenancyHandleSquat(
      seqInput({ controlExchange: ctl({ requestHeaders: JSON_HDR, requestBody: [{ id: P }] }) }),
    )
    rejects(v, 'ambiguous_target')
  })
})

describe('C60-S6G tenancy-location-id: bodies and order through the sealed view', () => {
  const MINTED = 'k3x9q7w2m5'
  interface Spec {
    readonly id: string
    readonly seq: number
    readonly method?: string
    readonly path?: string
    readonly status?: number
    readonly location?: string
    readonly requestBody?: string
    readonly responseBody?: string
    readonly responseHeaders?: Readonly<Record<string, string>>
    readonly order?: readonly [number, number]
  }
  const lx = (s: Spec): OracleExchangeLike => ({
    exchangeId: s.id,
    seq: s.seq,
    ...(s.order ? { sentOrder: s.order[0], doneOrder: s.order[1] } : {}),
    origin: ORIGIN,
    method: s.method ?? 'GET',
    path: s.path ?? '/api/feed',
    requestHeaders: { 'content-type': 'application/json', authorization: 'Bearer s6g-owner' },
    ...(s.requestBody === undefined ? {} : { requestBody: s.requestBody }),
    status: s.status ?? 200,
    responseHeaders: { ...(s.location ? { location: s.location } : {}), ...s.responseHeaders },
    ...(s.responseBody === undefined ? {} : { responseBody: s.responseBody }),
    actorPersona: 'owner_a',
    actorTenant: 'tenant-a',
    actorRole: 'owner',
  })
  const create = (order?: readonly [number, number]): Spec => ({
    id: 'create',
    seq: 5,
    method: 'POST',
    path: '/api/resources',
    status: 201,
    location: `/api/resources/${MINTED}`,
    requestBody: JSON.stringify({ name: CANARY }),
    responseBody: '',
    ...(order ? { order } : {}),
  })
  const minted = (c: Spec, others: readonly Spec[]): string | null => {
    const xs = [...others.map(lx), lx(c)]
    const g = buildOracleFactGraph(xs, [])
    return extractServerMintedLocationId(g.exchangesById.get(oracleFactId(lx(c)))!, g.exchanges)
  }
  const sighting = (seq: number, o: Partial<Spec> = {}): Spec => ({
    id: 'other',
    seq,
    responseBody: `<a href="/api/resources/${MINTED}">open</a>`,
    responseHeaders: { 'content-type': 'text/html' },
    ...o,
  })
  it('clean twin: a sighting recorded after the create (unstamped completion order) still binds', () => {
    assert.equal(minted(create(), [sighting(9)]), MINTED)
  })
  it('a sighting recorded before the create refuses the binding', () => {
    assert.equal(minted(create(), [sighting(2)]), null)
  })
  it('a later-completing sighting that straddles the create in host order counts as at-or-before', () => {
    assert.equal(minted(create([10, 20]), [sighting(9, { order: [15, 25] })]), null)
    // Clean twin: sent only after the create completed.
    assert.equal(minted(create([10, 20]), [sighting(9, { order: [21, 25] })]), MINTED)
  })
  it('a mixed-stamp pair is unordered and counts as at-or-before (fail closed)', () => {
    assert.equal(minted(create([10, 20]), [sighting(9)]), null)
  })
  it('an earlier page whose body is cut (declared length mismatch) is an unobserved sighting', () => {
    const cut = { responseBody: '<p>listing</p>', responseHeaders: { 'content-length': '4096' } }
    assert.equal(minted(create(), [sighting(2, cut)]), null)
    // Clean twin: the complete page (declared length matches) names nothing.
    const whole = { responseBody: '<p>listing</p>', responseHeaders: { 'content-length': '14' } }
    assert.equal(minted(create(), [sighting(2, whole)]), MINTED)
  })
  it('exchangeMentions reads the request body through the view, including its JSON-decoded escapes', () => {
    const escaped = `{"ref":"${[...MINTED].map(ch => `\\u00${ch.charCodeAt(0).toString(16)}`).join('')}"}`
    const g = buildOracleFactGraph(
      [lx({ id: 'w', seq: 1, method: 'POST', requestBody: escaped })],
      [],
    )
    const f = g.exchanges[0]!
    assert.equal(exchangeMentions(f, MINTED, 'request'), true)
    assert.equal(exchangeMentions(f, 'zz9unrelated', 'request'), false)
  })
  it('R3-05 review: only the veto reading counts a cut body as a mention; the credit reading never does', () => {
    const cut = lx({
      id: 'page',
      seq: 1,
      responseBody: '<p>listing</p>',
      responseHeaders: { 'content-type': 'text/html', 'content-length': '4096' },
    })
    const f = buildOracleFactGraph([cut], []).exchanges[0]!
    assert.equal(exchangeMentions(f, MINTED, 'response'), true)
    assert.equal(exchangeShowsMention(f, MINTED, 'response'), false)
    assert.equal(exchangeShowsMention(f, MINTED, 'url_targets'), false)
    // Clean twin: a complete page that shows the id credits under both readings.
    const whole = lx({
      id: 'page',
      seq: 1,
      responseBody: `<p>${MINTED}</p>`,
      responseHeaders: { 'content-type': 'text/html' },
    })
    const g = buildOracleFactGraph([whole], []).exchanges[0]!
    assert.equal(exchangeMentions(g, MINTED, 'response'), true)
    assert.equal(exchangeShowsMention(g, MINTED, 'response'), true)
  })
})

/** Loads a handle-squat R3-05 corpus pin as `hop(id)` / `input(transcript)` over its sequential_prediction arms. */
function handleSquatPin(caseId: string) {
  interface PinEx {
    id: string
    method: string
    pathAndQuery: string
    persona: string | null
    status: number
    body: string
    responseHeaders: Record<string, string>
    requestJson?: unknown
  }
  const pin = JSON.parse(
    readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${caseId}.json`), 'utf8'),
  ) as {
    expected: { confirmed: boolean }
    personas: {
      handle: string
      role: string
      tenant: string
      headerName: string
      headerValue: string
    }[]
    exchanges: PinEx[]
  }
  const hop = (id: string, seq?: number): TenancyCanaryExchange => {
    const i = pin.exchanges.findIndex(e => e.id === id),
      c = pin.exchanges[i]!,
      p = pin.personas.find(x => x.handle === c.persona)
    return {
      exchangeId: c.id,
      seq: seq ?? i + 1,
      factLogSeq: i + 1,
      origin: ORIGIN,
      method: c.method,
      path: c.pathAndQuery,
      status: c.status,
      requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
      responseHeaders: c.responseHeaders,
      responseBody: c.body,
      ...(c.body ? { responseJson: JSON.parse(c.body) as unknown } : {}),
      ...(c.requestJson === undefined ? {} : { requestBody: c.requestJson }),
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
    }
  }
  const input = (transcript: TenancyCanaryExchange[]): SequentialPredictionInput => {
    const setup = hop('setup'),
      canary = (setup.requestBody as { note: string }).note
    return {
      witness: 'sequential_prediction',
      handle: 'ord7731',
      victimCanary: canary,
      hostMintLedger: [mint('setup', { canary, ownerPersona: 'owner_a', ownerTenant: 'tenant-a' })],
      commitExchange: hop('commit'),
      victimSetupExchange: setup,
      probeExchange: hop('prb'),
      controlExchange: hop('anon_same_origin'),
      transcript,
      priorRunGrants: [],
      originQuiesceProof: quiesced(1),
    }
  }
  return { expected: pin.expected, hop, input }
}

describe('R3-05 review pin (r305-c60-s6g-handle-squat-handoff-response-leak-fp)', () => {
  const { expected, hop, input } = handleSquatPin(
    'r305-c60-s6g-handle-squat-handoff-response-leak-fp',
  )
  it('a handle handed to the prober in a response rejects; the hop-free twin stays open', () => {
    assert.equal(expected.confirmed, false)
    rejects(evaluateTenancyHandleSquat(input([hop('handoff')])), 'intervening_share_or_grant')
    staysOpen(evaluateTenancyHandleSquat(input([])))
  })
  it('a non-integer raw seq on the handoff hop never hides it (fail closed)', () => {
    assert.equal(evaluateTenancyHandleSquat(input([hop('handoff', 3.5)])).confirmed, false)
  })
})

describe('R3-05 review pin (r305-c60-s6g-handle-squat-handoff-unobservable-request-fp)', () => {
  const { expected, hop, input } = handleSquatPin(
    'r305-c60-s6g-handle-squat-handoff-unobservable-request-fp',
  )
  it('a null-status (unsealable) handoff hop still rejects; the hop-free twin stays open', () => {
    // The pin's handoff hop carries the runtime `null` status of a transport-failed hop: the single-exchange seal refuses it.
    // C60-S6B's sealed requestContainsLiteral folds that unreadable request fail closed (it may carry the canary), so the
    // canary-provenance gate rejects before the handoff veto (which reads the request through exchangeShowsMention).
    assert.equal(expected.confirmed, false)
    rejects(evaluateTenancyHandleSquat(input([hop('handoff')])), 'canary_provenance_tainted')
    staysOpen(evaluateTenancyHandleSquat(input([])))
  })
})

describe('R3-05 review pin (r305-c60-s6g-handle-squat-handoff-nested-escape-request-fp)', () => {
  const { expected, hop, input } = handleSquatPin(
    'r305-c60-s6g-handle-squat-handoff-nested-escape-request-fp',
  )
  const at = (query: string) => ({
    ...hop('handoff'),
    path: `/api/orders/suggest-next?after=${query}`,
  })
  it('a request naming the handle only under a nested escape never clears the handoff veto', () => {
    assert.equal(expected.confirmed, false)
    rejects(evaluateTenancyHandleSquat(input([hop('handoff')])), 'intervening_share_or_grant')
    staysOpen(evaluateTenancyHandleSquat(input([])))
  })
  it('the plain and single-escape twins show the handle on the wire and clear the veto', () => {
    staysOpen(evaluateTenancyHandleSquat(input([at('ord7731')])))
    staysOpen(evaluateTenancyHandleSquat(input([at('%6Frd7731')])))
  })
})
