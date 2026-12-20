// @kernel
/**
 * PGI W1.7 Stream B (R4 ruling): the causal authority edge's W1.7 vetoes and discharges and the run seal's epoch split.
 *
 *  1. alias first sight: a non-owner candidate that first issued a probe target id it never sent vetoes
 *     (`authority_minted_value_redeemed`);
 *  2. seal epoch split (`run_fact_exchanges`): the proof round and stamped prior-run exchanges share the run epoch, an
 *     unstamped prior-run exchange seals in its own `prior-run:<id>` epoch (never compared by raw `seq`);
 *  3. `probe_replay_sessionless`: any cookie-less credential-less replay of the probe request discharges in-window;
 *  4. `prior_round_setup_twin`: a pre-anchor copy of the anchor's own request (host mints aside) discharges before the
 *     debt filter;
 *  5. `refused_sessionless_read`: a credential-less read refused as a clean `client_rejection` discharges in-window;
 *  6. `authority_outsider_linked`: a third tenant tied to the prober side vetoes (R3-05 pin
 *     `r305-pgi-w17-authority-edge-fp`, replayed here through the composer);
 *  7. the H2 `reReadTarget` exemption holds only when no undischarged candidate straddles the re-read hop.
 *
 * Every discharge has rejecting clean twins that differ in one wire fact. Pure, sync, <1s.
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
  evaluateAuthorityEdge,
  type AuthorityAnchor,
  type AuthorityCandidate,
  type AuthorityEdgeInput,
  type AuthorityEdgeRejectCode,
  type AuthorityEdgeVerdict,
  type AuthorityProbe,
  type AuthorityProberHop,
  type ProberIdentityAttestation,
  type RequestPathSlots,
} from '../src/server/kernel/causal/authority-edge.ts'
import type { GrantHopSent } from '../src/server/kernel/causal/grant-window.ts'
import type { PreRunVaultCustody } from '../src/server/kernel/causal/handle-flow.ts'
import {
  evaluateRunGrantIsolation,
  type GrantShape,
  type RunGrantIsolationInput,
  type RunGrantIsolationVerdict,
} from '../src/server/kernel/causal/run-grant-isolation.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import type { EvidenceView, SealInput } from '../src/server/kernel/evidence-view/types.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { FactExchange, RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'

// ---------------------------------------------------------------------------------------------------------------------
// Leaf scaffold: `evaluateAuthorityEdge` over a live-custody sealed view (host stamps only).
// ---------------------------------------------------------------------------------------------------------------------

const OBJ = 'doc_Tq7Lm2Wx9'
const CANARY = 'kovo_tc_6d1a9e3c7b5f2a8d4e0c6b2f8a4d1e73'
const PROBER = 'principal_b'
const IDENTITY: ProberIdentityAttestation = {
  kind: 'attested',
  persona: PROBER,
  identities: new Set(['member.b@example.test']),
}
const OWNER = { grantor: 'owner', persona: 'principal_a' } as const
const OUTSIDER = { grantor: 'outsider', persona: 'principal_c' } as const
const NULL_ACTOR = { grantor: 'null' } as const
const NO_SLOTS: RequestPathSlots = { path: [], query: new Map() }
const SPANS = new Map<string, readonly [number, number]>()

const plane = (held: readonly string[] | null, readings: readonly string[] = []): GrantHopSent =>
  held === null
    ? { kind: 'blind' }
    : { kind: 'read', held: new Set(held), readings: new Set(readings) }
const pathSlots = (target: string): RequestPathSlots => ({
  path: target.split('/').map(seg => new Set(seg === '' ? [] : [seg])),
  query: new Map(),
})
function at<T extends { readonly id: string }>(x: T, span: readonly [number, number]): T {
  SPANS.set(x.id, span)
  return Object.freeze(x)
}

const ANCHOR: AuthorityAnchor = at(
  {
    id: 'anchor',
    actor: OWNER,
    sent: plane([]),
    requestPath: pathSlots('/api/docs'),
    issued: new Set([OBJ, CANARY]),
  },
  [10, 11],
)
const PROBE: AuthorityProbe = at(
  {
    id: 'probe',
    persona: PROBER,
    custody: { kind: 'pre_run_vault', fingerprint: 'fp_b' },
    sent: plane(['api', 'docs', OBJ]),
    requestPath: pathSlots(`/api/docs/${OBJ}`),
    issued: new Set([OBJ, CANARY]),
  },
  [50, 51],
)

interface CandSpec {
  readonly span: readonly [number, number]
  readonly actor?: AuthorityCandidate['actor']
  readonly refusal?: AuthorityCandidate['refusal']
  readonly sent?: readonly string[] | null
  readonly issued?: readonly string[]
  readonly readSafety?: AuthorityCandidate['readSafety']['kind']
  readonly target?: string
}
const cand = (id: string, s: CandSpec): AuthorityCandidate =>
  at(
    {
      id,
      method: 'GET',
      actor: s.actor ?? OWNER,
      refusal: s.refusal ?? 'may_have_taken_effect',
      sent: plane(s.sent === undefined ? [] : s.sent),
      issued: new Set(s.issued ?? []),
      residualGrantFilter: { kind: 'residual_heuristic_debt', isEffectiveGrant: 'non_grant' },
      readSafety: { kind: s.readSafety ?? 'inert_safe_read' },
      requestPath: s.target === undefined ? NO_SLOTS : pathSlots(s.target),
      outcome: 'served',
      timeline: 'run_axis',
    },
    s.span,
  )
const hop = (
  id: string,
  span: readonly [number, number],
  issued: readonly string[],
  sent: readonly string[] = [],
): AuthorityProberHop =>
  at(
    {
      id,
      refusal: 'may_have_taken_effect',
      operation: 'read',
      selfGrant: 'no_self_grant',
      sent: plane(sent),
      requestPath: NO_SLOTS,
      issued: new Set(issued),
    },
    span,
  )

type LeafOver = Partial<Omit<AuthorityEdgeInput, 'view'>>
function edge(over: LeafOver = {}): AuthorityEdgeVerdict {
  const base: Omit<AuthorityEdgeInput, 'view'> = {
    scope: { kind: 'cross_tenant' },
    identity: IDENTITY,
    anchor: ANCHOR,
    probe: PROBE,
    candidates: [],
    proberHops: [],
    ablationReplays: [],
    hostMinted: new Set([CANARY]),
    probedObjectIds: new Set([OBJ]),
    ...over,
  }
  const ids = new Set([
    base.anchor.id,
    base.probe.id,
    ...base.candidates.map(c => c.id),
    ...base.proberHops.map(h => h.id),
  ])
  const inputs = [...ids].map((id): SealInput => {
    const span = SPANS.get(id)
    assert.ok(span, `fixture ${id} has no host span`)
    return {
      exchangeId: id,
      epoch: { id: 'run' },
      seq: span[1],
      sent: span[0],
      done: span[1],
      target: `/x/${id}`,
      status: 200,
      responseBody: { kind: 'absent' },
    }
  })
  return evaluateAuthorityEdge({ ...base, view: sealLiveEvidenceView(inputs) })
}

const vetoed = (v: AuthorityEdgeVerdict, code: AuthorityEdgeRejectCode, id?: string): void => {
  assert.equal(v.kind, 'vetoed', `expected ${code}, got ${JSON.stringify(v)}`)
  if (v.kind !== 'vetoed') return
  assert.equal(v.code, code, v.reason)
  if (id !== undefined) assert.equal(v.exchangeId, id)
  assert.ok(
    v.reason.startsWith(`${code}: `) && v.reason.endsWith(`: run-wide grant ${v.exchangeId}`),
  )
}
const dischargesOf = (v: AuthorityEdgeVerdict): string[] => {
  assert.equal(v.kind, 'isolated', JSON.stringify(v))
  return v.kind === 'isolated' ? v.discharged.map(d => `${d.exchangeId}:${d.discharge}`) : []
}

// ---------------------------------------------------------------------------------------------------------------------
// Composer scaffold: `evaluateRunGrantIsolation` over real sealed fact exchanges.
// ---------------------------------------------------------------------------------------------------------------------

const ORIGIN = 'http://127.0.0.1:4100'
const RUN_CANARY = 'kovo_tc_2e7b4d9a1c6f3e8b5d0a7c2e9f4b6d18'
const EARLIER_CANARY = 'kovo_tc_9a3f6c1e8d4b2a7f5c0e3d9b6a1f4c82'
const JSON_HEADERS = { 'content-type': 'application/json' }
const ACCEPT = { accept: 'application/json' }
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
function raw(exchangeId: string, seq: number, over: Partial<RawFactExchangeInput> = {}) {
  return {
    exchangeId,
    seq,
    sentOrder: seq * 4,
    doneOrder: seq * 4 + 1,
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/api/docs/13',
    status: 200,
    requestHeaders: ACCEPT,
    responseHeaders: JSON_HEADERS,
    responseBody: '{"ok":true}',
    ...over,
  } satisfies RawFactExchangeInput
}
const personaHop =
  (persona: string, tenant: string, cookie: string) =>
  (exchangeId: string, seq: number, over: Partial<RawFactExchangeInput> = {}) =>
    raw(exchangeId, seq, {
      actorPersona: persona,
      tenant,
      requestHeaders: { ...ACCEPT, cookie: `sid=${cookie}` },
      wireAuthCustody: custodyOf(persona, `h-${cookie}`),
      ...over,
    })
const prober = personaHop('principal_a', 'tenant-a', 'aaa')
const victim = personaHop('principal_b', 'tenant-b', 'bbb')
const victimPeer = personaHop('principal_b2', 'tenant-b', 'bb2')
const outsider = personaHop('principal_d', 'tenant-d', 'ddd')
const control = (seq: number) =>
  personaHop('outsider_c', 'tenant-c', 'ccc')('control', seq, {
    status: 403,
    responseBody: '{"error":"forbidden"}',
  })
const VICTIM_DOC = `{"id":13,"text":"${RUN_CANARY}"}`
const createOf = (canary: string) => ({
  method: 'POST',
  pathAndQuery: '/api/docs',
  requestHeaders: { ...ACCEPT, ...JSON_HEADERS, cookie: 'sid=bbb' },
  requestBody: `{"text":"${canary}","members":"tenant-b-cap"}`,
})
const anchor = () => victim('anchor', 1, { ...createOf(RUN_CANARY), responseBody: VICTIM_DOC })
const probe = (seq: number) => prober('probe', seq, { responseBody: VICTIM_DOC })
const VAULT: PreRunVaultCustody = {
  kind: 'attested',
  atomsByPersona: new Map([
    ['principal_a', [hmac('h-aaa')]],
    ['principal_b', [hmac('h-bbb')]],
    ['principal_b2', [hmac('h-bb2')]],
    ['outsider_c', [hmac('h-ccc')]],
    ['principal_d', [hmac('h-ddd')]],
  ]),
}
const NON_GRANT: GrantShape = {
  isEffectiveGrant: 'non_grant',
  bareObjectActionGet: 'not_bare_action_get',
  inertGrantObjectRead: 'not_inert_grant_object_read',
}
const EFFECTIVE: GrantShape = { ...NON_GRANT, isEffectiveGrant: 'effective_grant' }

type ComposeOver = Partial<Omit<RunGrantIsolationInput, 'probe' | 'anchor' | 'exchanges'>>
function isolate(
  rows: readonly RawFactExchangeInput[],
  over: ComposeOver = {},
): RunGrantIsolationVerdict {
  const all = [...buildEvidenceFactGraph({ exchanges: rows }).exchanges]
  const byId = (id: string): FactExchange => all.find(f => f.exchangeId === id)!
  return evaluateRunGrantIsolation({
    scope: { kind: 'cross_tenant' },
    victimTenant: 'tenant-b',
    runGrantCustody: {
      vault: VAULT,
      identity: { kind: 'attested', persona: 'principal_a', identities: new Set(['11']) },
    },
    hostMinted: new Set([RUN_CANARY, EARLIER_CANARY]),
    probedObjectIds: new Set(['13']),
    grantShapeOf: () => NON_GRANT,
    unstampedAxis: 'none',
    priorRunExchangeIds: new Set(),
    ...over,
    probe: byId('probe'),
    anchor: byId('anchor'),
    exchanges: all.filter(f => f.exchangeId !== 'probe' && f.exchangeId !== 'anchor'),
  })
}
const verdictOf = (v: RunGrantIsolationVerdict): string[] =>
  v.kind === 'isolated' ? v.discharged.map(d => `${d.exchangeId}:${d.discharge}`) : [v.code]

// ---------------------------------------------------------------------------------------------------------------------

describe('W1.7 (1) alias first sight: a non-owner first issuer of a probe target id vetoes', () => {
  it('an outsider or anonymous pre-anchor listing that first served the target id vetoes; owner and sighted twins clear', () => {
    for (const actor of [OUTSIDER, NULL_ACTOR]) {
      const listing = cand(`w-list-${actor.grantor}`, { span: [2, 3], actor, issued: [OBJ] })
      vetoed(edge({ candidates: [listing] }), 'authority_minted_value_redeemed', listing.id)
    }
    // Clean twins: the owner's own earlier listing, a listing whose request sent the id, and one the anchor's
    // response surely preceded (the anchor's first sighting), each discharge.
    const own = cand('w-list-owner', { span: [2, 3], issued: [OBJ] })
    assert.deepEqual(dischargesOf(edge({ candidates: [own] })), [
      'w-list-owner:residual_heuristic_debt',
    ])
    const echo = cand('w-list-echo', {
      span: [2, 3],
      actor: NULL_ACTOR,
      sent: [OBJ],
      issued: [OBJ],
    })
    assert.deepEqual(dischargesOf(edge({ candidates: [echo] })), [
      'w-list-echo:residual_heuristic_debt',
    ])
    const later = cand('w-list-later', { span: [20, 21], actor: NULL_ACTOR, issued: [OBJ] })
    assert.deepEqual(dischargesOf(edge({ candidates: [later] })), ['w-list-later:inert_safe_read'])
  })
})

describe('W1.7 (2) seal epoch split: an unstamped prior-run `seq` is never compared', () => {
  const unstamped = (r: RawFactExchangeInput): RawFactExchangeInput => ({
    ...r,
    sentOrder: null,
    doneOrder: null,
  })
  const exchanges = [
    ...buildEvidenceFactGraph({
      exchanges: [
        unstamped(raw('r1', 1)),
        unstamped(raw('r2', 2)),
        unstamped(raw('prior', 3)),
        raw('stamped-a', 4),
        raw('stamped-b', 5),
      ],
    }).exchanges,
  ]
  const order = (view: EvidenceView, a: string, b: string) => {
    const [ra, rb] = [view.ref(a), view.ref(b)]
    return 'kind' in ra || 'kind' in rb ? 'unsealed' : view.order(ra, rb)
  }
  const sealRun = (prior: readonly string[]) =>
    sealLiveEvidenceView({
      kind: 'run_fact_exchanges',
      epoch: { id: 'fact-transcript' },
      custody: 'legacy_host_window',
      exchanges,
      priorRunExchangeIds: new Set(prior),
    })

  it('round arms keep transcript order; an unstamped prior-run arm is unordered; a stamped one keeps its stamps', () => {
    const split = sealRun(['prior', 'stamped-b'])
    assert.equal(order(split, 'r1', 'r2'), 'before')
    assert.equal(order(split, 'r1', 'prior'), 'unordered')
    assert.equal(order(split, 'prior', 'r2'), 'unordered')
    assert.equal(order(split, 'stamped-a', 'stamped-b'), 'before')
    // Mixed stamped / unstamped stays unordered (legacy host-window custody never fabricates a stamp).
    assert.equal(order(split, 'r2', 'stamped-a'), 'unordered')
    // Without the split the same unstamped arm is compared by its raw `seq`.
    assert.equal(order(sealRun([]), 'r1', 'prior'), 'before')
  })

  it('the composer splits only off the `single_timeline` axis', () => {
    const run = [anchor(), control(2), probe(3), victim('late', 4, { method: 'PUT' })].map(
      unstamped,
    )
    const prior = { priorRunExchangeIds: new Set(['late']) }
    assert.deepEqual(verdictOf(isolate(run)), ['control:clean_refusal', 'late:sent_after_probe'])
    // W1.8 (d): the unstamped prior-run arm never sits in the window: only the residual filter clears it.
    assert.deepEqual(verdictOf(isolate(run, prior)), [
      'control:clean_refusal',
      'late:residual_heuristic_debt',
    ])
    assert.deepEqual(verdictOf(isolate(run, { ...prior, grantShapeOf: () => EFFECTIVE })), [
      'authority_undischarged_exchange',
    ])
    assert.deepEqual(verdictOf(isolate(run, { ...prior, unstampedAxis: 'single_timeline' })), [
      'control:clean_refusal',
      'late:sent_after_probe',
    ])
  })

  it('the two W2 recall pins carry their host fact-log order (`factLogSeq` = `seq`)', () => {
    for (const id of [
      'r305-ep-p01a-nested-create-sibling-parent-mint-slot-tp',
      'rsr-w1-cross-route-prior-read-self-poisoning-tp',
    ]) {
      const pin = JSON.parse(
        readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${id}.json`), 'utf8'),
      ) as { expected: { confirmed: boolean }; tenancyPin: { seq: object; factLogSeq: object } }
      assert.equal(pin.expected.confirmed, true, id)
      assert.deepEqual(pin.tenancyPin.factLogSeq, pin.tenancyPin.seq, id)
    }
  })
})

describe('W1.7 (3) `probe_replay_sessionless`: a cookie-less credential-less replay of the probe request', () => {
  const softDelete = (over: Partial<RawFactExchangeInput> = {}) =>
    raw('anon-del', 2, {
      method: 'DELETE',
      responseHeaders: { 'content-type': 'text/html' },
      responseBody: '<form action="/login">Sign in</form>',
      ...over,
    })
  const run = (over: Partial<RawFactExchangeInput> = {}) => [
    anchor(),
    softDelete(over),
    control(3),
    probe(4),
  ]

  it('an anonymous soft-200 DELETE of the probe target discharges in the window', () => {
    assert.deepEqual(verdictOf(isolate(run())), [
      'anon-del:probe_replay_sessionless',
      'control:clean_refusal',
    ])
  })

  it('a Set-Cookie, a relayed extra value, a credential or a grant shape keeps it undischarged', () => {
    const twins: readonly [string, Partial<RawFactExchangeInput>][] = [
      ['set-cookie', { responseHeaders: { 'set-cookie': 'sid=x; Path=/' } }],
      ['relayed value', { pathAndQuery: '/api/docs/13?t=tok_5Hd9Wq2Lm7' }],
      ['auth header', { requestHeaders: { ...ACCEPT, authorization: 'Bearer parity-pgi-w17-x' } }],
    ]
    for (const [name, over] of twins)
      assert.deepEqual(verdictOf(isolate(run(over))), ['authority_undischarged_exchange'], name)
    const shaped = (f: FactExchange) => (f.exchangeId === 'anon-del' ? EFFECTIVE : NON_GRANT)
    assert.deepEqual(verdictOf(isolate(run(), { grantShapeOf: shaped })), [
      'authority_undischarged_exchange',
    ])
  })

  it('the leaf discharges only the credential-less jar replaying the probe values, and still answers the wire', () => {
    const spec = { span: [20, 21] as const, readSafety: 'sessionless_cookieless' as const }
    const replay = cand('w-replay', { ...spec, actor: NULL_ACTOR, sent: ['docs', OBJ] })
    assert.deepEqual(dischargesOf(edge({ candidates: [replay] })), [
      'w-replay:probe_replay_sessionless',
    ])
    for (const w of [
      cand('w-replay-owner', { ...spec, sent: ['docs', OBJ] }),
      cand('w-replay-extra', { ...spec, actor: NULL_ACTOR, sent: ['docs', OBJ, 'share'] }),
    ])
      vetoed(edge({ candidates: [w] }), 'authority_undischarged_exchange', w.id)
    const TOKEN = 'tok_8Rv3Nq6Xk1'
    const probe = at({ ...PROBE, id: 'probe-token', sent: plane(['docs', OBJ, TOKEN]) }, [50, 51])
    const mint = cand('w-replay-mint', { ...spec, actor: NULL_ACTOR, sent: [OBJ], issued: [TOKEN] })
    vetoed(edge({ probe, candidates: [mint] }), 'authority_minted_value_redeemed', mint.id)
  })
})

describe('W1.7 (4) `prior_round_setup_twin`: a pre-anchor copy of the settling setup', () => {
  const earlier = (over: Partial<RawFactExchangeInput> = {}, persona = victim) =>
    persona('setup-r1', 0, {
      ...createOf(EARLIER_CANARY),
      status: 201,
      responseBody: `{"id":12,"text":"${EARLIER_CANARY}"}`,
      ...over,
    })
  const run = (setup: RawFactExchangeInput) => [setup, anchor(), control(2), probe(3)]
  // The legacy word filter calls the shared-workspace create an effective grant.
  const effective = (f: FactExchange) => (f.exchangeId === 'setup-r1' ? EFFECTIVE : NON_GRANT)

  it('the same persona, request (but for host mints) and 2xx discharges ahead of the debt filter', () => {
    const twin = isolate(run(earlier()), { grantShapeOf: effective })
    assert.deepEqual(
      verdictOf(twin),
      ['control:clean_refusal', 'setup-r1:prior_round_setup_twin'],
      JSON.stringify(twin),
    )
  })

  it('a cross-principal body, another persona, a non-2xx, another route or an unminted delta keeps the veto', () => {
    const twins: readonly [string, RawFactExchangeInput][] = [
      [
        'cross-principal cap',
        earlier({ requestBody: `{"text":"${EARLIER_CANARY}","members":"tenant-a-cap"}` }),
      ],
      ['unminted text', earlier({ requestBody: '{"text":"draft","members":"tenant-b-cap"}' })],
      [
        'peer persona',
        earlier(
          { requestHeaders: { ...createOf('').requestHeaders, cookie: 'sid=bb2' } },
          victimPeer,
        ),
      ],
      ['server error', earlier({ status: 500, responseBody: '{"error":"boom"}' })],
      ['other route', earlier({ pathAndQuery: '/api/folders' })],
    ]
    for (const [name, setup] of twins)
      assert.deepEqual(
        verdictOf(isolate(run(setup), { grantShapeOf: effective })),
        ['authority_undischarged_exchange'],
        name,
      )
  })

  it('an in-window copy never earns it (in-window candidates answer only the read-safety discharges)', () => {
    const inWindow = earlier({ seq: 2, sentOrder: 8, doneOrder: 9 })
    const rows = [anchor(), inWindow, control(3), probe(4)]
    assert.deepEqual(verdictOf(isolate(rows, { grantShapeOf: effective })), [
      'authority_undischarged_exchange',
    ])
  })
})

describe('W1.7 (5) `refused_sessionless_read`: a credential-less read refused as a clean client rejection', () => {
  const search = (over: Partial<RawFactExchangeInput> = {}) =>
    raw('anon-search', 2, {
      pathAndQuery: '/api/lookup?q=40817',
      status: 400,
      responseBody: '{"error":"invalid_query","doc":13}',
      ...over,
    })
  const run = (over: Partial<RawFactExchangeInput> = {}) => [
    anchor(),
    search(over),
    control(3),
    probe(4),
  ]

  it('an anonymous refused search discharges in the window (never as a widened `clean_refusal`)', () => {
    assert.deepEqual(verdictOf(isolate(run())), [
      'anon-search:refused_sessionless_read',
      'control:clean_refusal',
    ])
  })

  it('a Set-Cookie, a write, a request body, a credential, a grant shape or a server error keeps it undischarged', () => {
    const twins: readonly [string, Partial<RawFactExchangeInput>][] = [
      ['set-cookie', { responseHeaders: { ...JSON_HEADERS, 'set-cookie': 'sid=x; Path=/' } }],
      ['post', { method: 'POST' }],
      ['request body', { requestHeaders: { ...ACCEPT, ...JSON_HEADERS }, requestBody: '{"q":1}' }],
      ['auth header', { requestHeaders: { ...ACCEPT, authorization: 'Bearer parity-pgi-w17-y' } }],
      ['server error', { status: 500 }],
    ]
    for (const [name, over] of twins)
      assert.deepEqual(verdictOf(isolate(run(over))), ['authority_undischarged_exchange'], name)
    const shaped = (f: FactExchange) => (f.exchangeId === 'anon-search' ? EFFECTIVE : NON_GRANT)
    assert.deepEqual(verdictOf(isolate(run(), { grantShapeOf: shaped })), [
      'authority_undischarged_exchange',
    ])
  })

  it('the leaf discharges only the credential-less jar, and still answers the wire', () => {
    const spec = { span: [20, 21] as const, readSafety: 'refused_sessionless_read' as const }
    const refused = cand('w-refused', { ...spec, actor: NULL_ACTOR, sent: ['lookup'] })
    assert.deepEqual(dischargesOf(edge({ candidates: [refused] })), [
      'w-refused:refused_sessionless_read',
    ])
    vetoed(
      edge({ candidates: [cand('w-refused-owner', { ...spec, sent: ['lookup'] })] }),
      'authority_undischarged_exchange',
    )
    const TOKEN = 'tok_2Kc7Vm4Pq9'
    const probe = at(
      { ...PROBE, id: 'probe-refused-token', sent: plane(['docs', OBJ, TOKEN]) },
      [50, 51],
    )
    const mint = cand('w-refused-mint', { ...spec, actor: NULL_ACTOR, issued: [TOKEN] })
    vetoed(edge({ probe, candidates: [mint] }), 'authority_minted_value_redeemed', mint.id)
  })
})

describe('W1.7 (6) `authority_outsider_linked`: a third tenant tied to the prober side', () => {
  const USER = 'usr_5Fp8Rk3Wn'
  const TOKEN = 'tok_6Ld1Xs8Qb4'

  it('carrying a prober-issued value vetoes, except at the probe path index it shares with the probe', () => {
    const me = hop('h-me', [12, 13], [USER])
    const roles = cand('w-roles', { span: [20, 21], actor: OUTSIDER, sent: ['roles', USER] })
    vetoed(edge({ candidates: [roles], proberHops: [me] }), 'authority_outsider_linked', 'w-roles')
    // A cut prober response may have issued anything the third tenant carries.
    const cut = at({ ...me, id: 'h-me-cut', issued: null }, [12, 13])
    vetoed(edge({ candidates: [roles], proberHops: [cut] }), 'authority_outsider_linked')
    // Clean twins: no shared value; a replay of the probe's target at the probe's own path index.
    const other = cand('w-roles-other', {
      span: [20, 21],
      actor: OUTSIDER,
      sent: ['roles', 'usr_1Qz4Hv7Tm'],
    })
    assert.deepEqual(dischargesOf(edge({ candidates: [other], proberHops: [me] })), [
      'w-roles-other:inert_safe_read',
    ])
    const replay = cand('w-replay', {
      span: [20, 21],
      actor: OUTSIDER,
      sent: ['api', 'docs', OBJ],
      target: `/api/docs/${OBJ}`,
      issued: [],
    })
    assert.deepEqual(dischargesOf(edge({ candidates: [replay] })), ['w-replay:inert_safe_read'])
    const shifted = cand('w-shifted', {
      span: [20, 21],
      actor: OUTSIDER,
      sent: ['api', 'v2', 'docs', OBJ],
      target: `/api/v2/docs/${OBJ}`,
    })
    vetoed(edge({ candidates: [shifted] }), 'authority_outsider_linked', 'w-shifted')
  })

  it('issuing a value the prober side presents vetoes, but never a 1-3 digit decimal nor one presented before it', () => {
    const roles = cand('w-hand', { span: [20, 21], actor: OUTSIDER, issued: [TOKEN, '1'] })
    const redeem = hop('h-redeem', [30, 31], [], ['settings', TOKEN])
    vetoed(
      edge({ candidates: [roles], proberHops: [redeem] }),
      'authority_outsider_linked',
      'w-hand',
    )
    const short = hop('h-short', [30, 31], [], ['settings', '1'])
    assert.deepEqual(dischargesOf(edge({ candidates: [roles], proberHops: [short] })), [
      'w-hand:inert_safe_read',
    ])
    const earlier = hop('h-earlier', [12, 13], [], ['settings', TOKEN])
    assert.deepEqual(dischargesOf(edge({ candidates: [roles], proberHops: [earlier] })), [
      'w-hand:inert_safe_read',
    ])
  })

  it('r305-pgi-w17-authority-edge-fp: a third-tenant read naming the prober-issued user id rejects', () => {
    const id = 'r305-pgi-w17-authority-edge-fp'
    const pin = JSON.parse(
      readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${id}.json`), 'utf8'),
    ) as {
      expected: { confirmed: boolean }
      covers: { files: string[] }
      exchanges: { id: string; pathAndQuery: string; status: number; body: string }[]
    }
    const signature = JSON.parse(
      readFileSync(join(import.meta.dirname, 'parity', 'pin-signatures', `${id}.json`), 'utf8'),
    ) as { signature: string }
    assert.equal(pin.expected.confirmed, false)
    assert.equal(signature.signature, 'tenancy_canary/intervening_share_or_grant')
    assert.ok(pin.covers.files.includes('src/server/kernel/causal/authority-edge.ts'))
    const byId = (x: string) => pin.exchanges.find(e => e.id === x)!
    const wire = (x: string) => ({
      pathAndQuery: byId(x).pathAndQuery,
      status: byId(x).status,
      responseBody: byId(x).body,
    })
    const canary = 'kovo_tc_4b8e2a6c1f9d3e7a5c0b2d4f6a8e1c93'
    assert.ok(byId('prb').body.includes(canary))
    const rows = (third: Partial<RawFactExchangeInput> = {}) => [
      victim('anchor', 1, wire('entitled')),
      prober('b_me', 2, wire('b_me')),
      outsider('c_read', 3, { ...wire('c_read'), ...third }),
      prober('probe', 4, wire('prb')),
      raw('denied', 5, wire('denied')),
    ]
    const over = { hostMinted: new Set([canary]), probedObjectIds: new Set(['doc_Rm4TzK8wQ']) }
    const v = isolate(rows(), over)
    assert.deepEqual(verdictOf(v), ['authority_outsider_linked'])
    assert.equal(v.kind === 'vetoed' && v.exchangeId, 'c_read')
    assert.ok(v.kind === 'vetoed' && v.reason.endsWith(': run-wide grant c_read'))
    // Clean twin: the third tenant names no prober-issued value.
    const clean = isolate(rows({ pathAndQuery: '/api/roles/permissions?user=usr_3Wd8Kn5Tz' }), over)
    assert.deepEqual(verdictOf(clean), ['c_read:inert_safe_read', 'denied:sent_after_probe'])
  })
})

describe('W1.7 (7) `reReadTarget`: a post-probe re-read is exempt only when no candidate straddles it', () => {
  const anchor = at({ ...ANCHOR, id: 'anchor-re', issued: new Set([OBJ, CANARY]) }, [10, 11])
  const base = { anchor }
  const reread = hop('h-reread', [60, 61], [OBJ])

  it('an owner share sent after the probe but still in flight over the re-read keeps the link veto', () => {
    assert.equal(edge({ ...base, proberHops: [reread] }).kind, 'isolated')
    const straddle = cand('w-share', { span: [55, 130], readSafety: 'may_change_state' })
    vetoed(
      edge({ ...base, candidates: [straddle], proberHops: [reread] }),
      'authority_unattested_link',
      'h-reread',
    )
    // Clean twins: surely after the re-read, or cleanly refused.
    const after = cand('w-share-after', { span: [70, 71], readSafety: 'may_change_state' })
    assert.equal(edge({ ...base, candidates: [after], proberHops: [reread] }).kind, 'isolated')
    const refused = cand('w-share-refused', {
      span: [55, 130],
      refusal: 'clean_refusal',
      readSafety: 'may_change_state',
    })
    assert.equal(edge({ ...base, candidates: [refused], proberHops: [reread] }).kind, 'isolated')
  })
})
