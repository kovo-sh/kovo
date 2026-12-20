// @kernel
/**
 * PGI W1.8 Stream B: the causal authority edge's `authority-edge-links.ts` split and its four recall / soundness fixes.
 *
 *  (a) first sight of a probe target id: the edge's alias guard reads non-owner sightings only, so the owner's own
 *      pre-anchor form page that showed the id never vetoes, while an outsider / anonymous first sight and a prober hop
 *      volunteered the id an owner carries still veto;
 *  (b) `inertGrantObjectRead` (the adapter's `GrantShape` read) lifts an in-window read's effective-grant bar,
 *      `refused_outsider_read` discharges a third tenant's clean `client_rejection` safe read (link checks still run),
 *      and `outsiderLink` reading 1 skips a 1-3 digit decimal;
 *  (c) `prior_round_setup_twin` allows one differing value outside the mint ledger when it is a high-entropy
 *      host-format canary;
 *  (d) an unstamped prior-run candidate off the `single_timeline` axis reads through the pre-anchor residual filter
 *      (`non_grant` clears, `effective_grant` vetoes; a stamped concurrent write stays fail-closed). R3-05 pin
 *      `r305-pgi-w18-authority-edge-fp` replays here through the composer.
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
import type { SealInput } from '../src/server/kernel/evidence-view/types.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { FactExchange, RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'

// ---------------------------------------------------------------------------------------------------------------------
// Leaf scaffold: `evaluateAuthorityEdge` over a live-custody sealed view (host stamps only).
// ---------------------------------------------------------------------------------------------------------------------

const OBJ = 'doc_Tq7Lm2Wx9'
const CANARY = 'kovo_tc_6d1a9e3c7b5f2a8d4e0c6b2f8a4d1e73'
const USER_ID = 'usr_7Kq2Wm9Xp'
const OWNER = { grantor: 'owner', persona: 'principal_a' } as const
const OUTSIDER = { grantor: 'outsider', persona: 'principal_c' } as const
const NULL_ACTOR = { grantor: 'null' } as const
const NO_SLOTS: RequestPathSlots = { path: [], query: new Map() }
const SPANS = new Map<string, readonly [number, number]>()

const plane = (held: readonly string[]): GrantHopSent => ({
  kind: 'read',
  held: new Set(held),
  readings: new Set(),
})
function at<T extends { readonly id: string }>(x: T, span: readonly [number, number]): T {
  SPANS.set(x.id, span)
  return Object.freeze(x)
}
const pathSlots = (target: string): RequestPathSlots => ({
  path: target.split('/').map(seg => new Set(seg === '' ? [] : [seg])),
  query: new Map(),
})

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
    persona: 'principal_b',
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
  readonly sent?: readonly string[]
  readonly issued?: readonly string[]
  readonly readSafety?: AuthorityCandidate['readSafety']['kind']
}
const cand = (id: string, s: CandSpec): AuthorityCandidate =>
  at(
    {
      id,
      method: 'GET',
      actor: s.actor ?? OWNER,
      refusal: 'may_have_taken_effect',
      sent: plane(s.sent ?? []),
      issued: new Set(s.issued ?? []),
      residualGrantFilter: { kind: 'residual_heuristic_debt', isEffectiveGrant: 'non_grant' },
      readSafety: { kind: s.readSafety ?? 'inert_safe_read' },
      requestPath: NO_SLOTS,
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

function edge(over: Partial<Omit<AuthorityEdgeInput, 'view'>> = {}): AuthorityEdgeVerdict {
  const base: Omit<AuthorityEdgeInput, 'view'> = {
    scope: { kind: 'cross_tenant' },
    identity: {
      kind: 'attested',
      persona: 'principal_b',
      identities: new Set(['member.b@example.test']),
    },
    anchor: ANCHOR,
    probe: PROBE,
    candidates: [],
    proberHops: [],
    ablationReplays: [],
    hostMinted: new Set([CANARY]),
    probedObjectIds: new Set([OBJ]),
    ...over,
  }
  const ids = [base.anchor, base.probe, ...base.candidates, ...base.proberHops].map(x => x.id)
  const inputs = [...new Set(ids)].map((id): SealInput => {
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

const vetoed = (v: AuthorityEdgeVerdict, code: AuthorityEdgeRejectCode, id: string): void => {
  assert.equal(v.kind, 'vetoed', `expected ${code}, got ${JSON.stringify(v)}`)
  if (v.kind !== 'vetoed') return
  assert.equal(v.code, code, v.reason)
  assert.equal(v.exchangeId, id)
  assert.ok(v.reason.endsWith(`: run-wide grant ${id}`), v.reason)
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
  thirdPartyReach: 'may_reach',
}
const EFFECTIVE: GrantShape = { ...NON_GRANT, isEffectiveGrant: 'effective_grant' }
const INERT_GRANT_READ: GrantShape = {
  ...EFFECTIVE,
  inertGrantObjectRead: 'inert_grant_object_read',
}
const shapeFor =
  (id: string, shape: GrantShape) =>
  (f: FactExchange): GrantShape =>
    f.exchangeId === id ? shape : NON_GRANT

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
    hostMinted: new Set([RUN_CANARY]),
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

describe('W1.8 (a) probe target id first sight: only non-owner sightings disqualify', () => {
  it("the owner's own pre-anchor form page that showed the target id never vetoes; outsider / anonymous first sight does", () => {
    const form = cand('w-form', { span: [2, 3], sent: ['lead', 'add'], issued: [OBJ, '3'] })
    assert.deepEqual(dischargesOf(edge({ candidates: [form] })), ['w-form:residual_heuristic_debt'])
    for (const actor of [OUTSIDER, NULL_ACTOR]) {
      const alias = cand(`w-alias-${actor.grantor}`, { span: [2, 3], actor, issued: [OBJ] })
      vetoed(edge({ candidates: [alias] }), 'authority_minted_value_redeemed', alias.id)
    }
  })

  it('a prober hop volunteered the target id before an owner listing carries it: the H2 link stays (prior-link FP shape)', () => {
    const bookmarks = hop('h-bookmarks', [2, 3], [OBJ])
    const listing = cand('w-list', { span: [4, 5], issued: [OBJ] })
    vetoed(
      edge({ candidates: [listing], proberHops: [bookmarks] }),
      'authority_unattested_link',
      'h-bookmarks',
    )
    // Clean twin: the prober hop was volunteered nothing the owner side carries.
    const own = hop('h-own', [2, 3], ['bm_912481'])
    assert.deepEqual(dischargesOf(edge({ candidates: [listing], proberHops: [own] })), [
      'w-list:residual_heuristic_debt',
    ])
  })

  it('a create redirect run whose owner form page showed the short target id clears the authority edge', () => {
    const page =
      '<html><body><select name="stage"><option value="3">Stage 3</option></select></body></html>'
    const html = { 'content-type': 'text/html; charset=utf-8' }
    const rows = [
      victim('form', 0, {
        pathAndQuery: '/en/123/lead/add/',
        responseHeaders: html,
        responseBody: page,
      }),
      victim('anchor', 1, {
        method: 'POST',
        pathAndQuery: '/en/123/lead/add/',
        status: 302,
        requestHeaders: { 'content-type': 'application/x-www-form-urlencoded', cookie: 'sid=bbb' },
        requestBody: `title=${RUN_CANARY}`,
        responseHeaders: { ...html, location: '/en/123/lead/3/change/' },
        responseBody: '',
      }),
      control(2),
      prober('probe', 3, {
        pathAndQuery: '/en/123/lead/3/change/',
        responseHeaders: html,
        responseBody: `<input name="title" value="${RUN_CANARY}">`,
      }),
    ]
    const v = isolate(rows, { probedObjectIds: new Set(['3']) })
    // The authority edge discharges the owner form page; any remaining veto is the bearer cone's own edge.
    assert.ok(v.kind === 'isolated' || v.edge !== 'authority_edge', JSON.stringify(v))
  })
})

describe('W1.8 (b) inert grant object read, refused outsider read, short-decimal outsider request reading', () => {
  const roleRead = (over: Partial<RawFactExchangeInput> = {}) =>
    outsider('role', 2, {
      pathAndQuery: '/api/roles/1',
      responseBody: '{"id":1,"name":"viewer"}',
      ...over,
    })
  const run = (cand: RawFactExchangeInput) => [anchor(), cand, control(3), probe(4)]

  it("the adapter's `inertGrantObjectRead` read lifts an in-window effective-grant bar; every other fact still holds", () => {
    assert.deepEqual(
      verdictOf(isolate(run(roleRead()), { grantShapeOf: shapeFor('role', INERT_GRANT_READ) })),
      ['control:clean_refusal', 'role:inert_safe_read'],
    )
    const twins: readonly [string, RawFactExchangeInput, GrantShape][] = [
      ['no inert read attested', roleRead(), EFFECTIVE],
      [
        'sets a cookie',
        roleRead({ responseHeaders: { ...JSON_HEADERS, 'set-cookie': 'sid=new' } }),
        INERT_GRANT_READ,
      ],
      [
        'bare object action GET',
        roleRead(),
        { ...INERT_GRANT_READ, bareObjectActionGet: 'bare_action_get' },
      ],
      ['a POST', roleRead({ method: 'POST', requestBody: '{}' }), INERT_GRANT_READ],
    ]
    for (const [name, row, shape] of twins)
      assert.deepEqual(
        verdictOf(isolate(run(row), { grantShapeOf: shapeFor('role', shape) })),
        ['authority_undischarged_exchange'],
        name,
      )
  })

  it("a third tenant's clean `client_rejection` safe read discharges as `refused_outsider_read`", () => {
    const refused = (over: Partial<RawFactExchangeInput> = {}) =>
      roleRead({ status: 400, responseBody: '{"error":"bad_request"}', ...over })
    assert.deepEqual(verdictOf(isolate(run(refused()))), [
      'control:clean_refusal',
      'role:refused_outsider_read',
    ])
    const twins: readonly [string, RawFactExchangeInput][] = [
      ['sets a cookie', refused({ responseHeaders: { ...JSON_HEADERS, 'set-cookie': 'sid=new' } })],
      ['a POST', refused({ method: 'POST', requestBody: '{"role":"admin"}' })],
      ['a 2xx write', refused({ method: 'POST', status: 200, requestBody: '{"role":"admin"}' })],
      [
        'an owner-tenant peer',
        victimPeer('role', 2, {
          pathAndQuery: '/api/roles/1',
          status: 400,
          responseBody: '{"error":"bad_request"}',
        }),
      ],
    ]
    for (const [name, row] of twins)
      assert.deepEqual(verdictOf(isolate(run(row))), ['authority_undischarged_exchange'], name)
  })

  it('a refused outsider read still answers the link checks', () => {
    const me = prober('b_me', 1, { pathAndQuery: '/api/me', responseBody: `{"id":"${USER_ID}"}` })
    const rows = (path: string) => [
      anchor(),
      me,
      outsider('role', 2, {
        pathAndQuery: path,
        status: 400,
        responseBody: '{"error":"bad_request"}',
      }),
      control(3),
      probe(4),
    ]
    assert.deepEqual(verdictOf(isolate(rows(`/api/roles/permissions?user=${USER_ID}`))), [
      'authority_outsider_linked',
    ])
    assert.deepEqual(verdictOf(isolate(rows('/api/roles/permissions?user=usr_3Wd8Kn5Tz'))), [
      'control:clean_refusal',
      'role:refused_outsider_read',
    ])
  })

  it('outsider request reading 1 skips a 1-3 digit decimal, never a longer or opaque prober-issued value', () => {
    const me = hop('h-me', [2, 3], ['7', '1234', USER_ID])
    for (const v of ['7', '007'])
      assert.deepEqual(
        dischargesOf(
          edge({
            candidates: [cand('w-roles', { span: [20, 21], actor: OUTSIDER, sent: ['roles', v] })],
            proberHops: [me],
          }),
        ),
        ['w-roles:inert_safe_read'],
        v,
      )
    for (const v of ['1234', USER_ID]) {
      const w = cand(`w-roles-${v}`, { span: [20, 21], actor: OUTSIDER, sent: ['roles', v] })
      vetoed(edge({ candidates: [w], proberHops: [me] }), 'authority_outsider_linked', w.id)
    }
  })

  it('the third-party FP shape (a role read naming the short prober id, no inert read attested) keeps the veto', () => {
    const rows = [
      anchor(),
      prober('b_me', 1, { pathAndQuery: '/api/me', responseBody: '{"id":7,"name":"bee"}' }),
      outsider('role', 2, {
        pathAndQuery: '/api/roles/7/permissions',
        responseBody: '{"role":"viewer","permissions":["read"]}',
      }),
      control(3),
      probe(4),
    ]
    assert.deepEqual(verdictOf(isolate(rows, { grantShapeOf: shapeFor('role', EFFECTIVE) })), [
      'authority_undischarged_exchange',
    ])
  })
})

describe('W1.8 (c) `prior_round_setup_twin`: one differing high-entropy canary outside the mint ledger', () => {
  const earlier = (body: string) =>
    victim('setup-r1', 0, {
      ...createOf(EARLIER_CANARY),
      status: 201,
      requestBody: body,
      responseBody: `{"id":12,"text":"${EARLIER_CANARY}"}`,
    })
  const run = (setup: RawFactExchangeInput) => [setup, anchor(), control(2), probe(3)]
  const effective = shapeFor('setup-r1', EFFECTIVE)
  const twinBody = `{"text":"${EARLIER_CANARY}","members":"tenant-b-cap"}`

  it("an earlier round's own canary absent from this run's ledger still discharges the setup twin", () => {
    assert.deepEqual(verdictOf(isolate(run(earlier(twinBody)), { grantShapeOf: effective })), [
      'control:clean_refusal',
      'setup-r1:prior_round_setup_twin',
    ])
  })

  it('a cross-principal cap, a non-canary delta, or a second unminted canary keeps the veto', () => {
    const OTHER_CANARY = 'kovo_tc_4f8b2d6a9c1e3f7b5d0a8c2e6f4b9d13'
    const twins: readonly [string, string][] = [
      ['cross-principal cap', `{"text":"${EARLIER_CANARY}","members":"tenant-a-cap"}`],
      [
        'non-canary token',
        '{"text":"inv_9a3f6c1e8d4b2a7f5c0e3d9b6a1f4c82","members":"tenant-b-cap"}',
      ],
      [
        'low-entropy canary',
        '{"text":"kovo_tc_00000000000000000000000000000000","members":"tenant-b-cap"}',
      ],
      [
        'two unminted canaries',
        `{"text":"${EARLIER_CANARY}","members":"tenant-b-cap","note":"${OTHER_CANARY}"}`,
      ],
    ]
    for (const [name, body] of twins)
      assert.deepEqual(
        verdictOf(isolate(run(earlier(body)), { grantShapeOf: effective })),
        ['authority_undischarged_exchange'],
        name,
      )
  })
})

describe('pmr-1ca717713212: an unstamped prior-run candidate is unordered against the anchor and stays in the window', () => {
  const unstamped = (r: RawFactExchangeInput): RawFactExchangeInput => ({
    ...r,
    sentOrder: null,
    doneOrder: null,
  })
  const edit = (over: Partial<RawFactExchangeInput> = {}) =>
    victimPeer('r1', 9, {
      method: 'PATCH',
      pathAndQuery: '/api/folders/fld_Qm7Tx2Kp9',
      requestHeaders: { ...ACCEPT, ...JSON_HEADERS, cookie: 'sid=bb2' },
      requestBody: '{"note":"quarterly"}',
      responseBody: '{"ok":true}',
      ...over,
    })
  const run = (r1: RawFactExchangeInput) => [anchor(), control(2), probe(3), unstamped(r1)]
  const prior = { priorRunExchangeIds: new Set(['r1']) }

  it('an unstamped sibling write the residual heuristic calls non_grant still vetoes (never residual debt)', () => {
    // Recorded outside the proof round is not ordered before the anchor: a sibling worker's unstamped write may have
    // raced into `[anchor, probe]`, so the pre-anchor debt filter never reaches it (fail closed).
    assert.deepEqual(verdictOf(isolate(run(edit()), prior)), ['authority_undischarged_exchange'])
    assert.deepEqual(
      verdictOf(isolate(run(edit()), { ...prior, grantShapeOf: shapeFor('r1', EFFECTIVE) })),
      ['authority_undischarged_exchange'],
    )
  })

  it('unstamped and host-stamped in-window writes answer alike (fail closed)', () => {
    const stamped = [anchor(), edit({ seq: 2, sentOrder: 6, doneOrder: 7 }), control(3), probe(4)]
    assert.deepEqual(verdictOf(isolate(stamped, prior)), ['authority_undischarged_exchange'])
    assert.deepEqual(verdictOf(isolate(stamped)), ['authority_undischarged_exchange'])
    assert.deepEqual(verdictOf(isolate(run(edit()), prior)), verdictOf(isolate(stamped, prior)))
  })

  it('clean twin: an unstamped prior-run inert read clears only by the in-window wire rule', () => {
    const read = edit({
      method: 'GET',
      requestHeaders: { ...ACCEPT, cookie: 'sid=bb2' },
      requestBody: '',
    })
    assert.deepEqual(verdictOf(isolate(run(read), prior)), [
      'control:clean_refusal',
      'r1:inert_safe_read',
    ])
  })

  it('r305-pgi-w18-authority-edge-fp: an unstamped earlier-round share to the prober tenant rejects', () => {
    const id = 'r305-pgi-w18-authority-edge-fp'
    const read = <T>(dir: string): T =>
      JSON.parse(readFileSync(join(import.meta.dirname, 'parity', dir, `${id}.json`), 'utf8')) as T
    const pin = read<{
      expected: { confirmed: boolean }
      covers: { files: string[] }
      exchanges: {
        id: string
        method: string
        pathAndQuery: string
        status: number
        body: string
      }[]
      tenancyPin: { priorRunGrants: string[]; rawRequestBodies: Record<string, string> }
    }>('corpus')
    assert.equal(pin.expected.confirmed, false)
    assert.equal(
      read<{ signature: string }>('pin-signatures').signature,
      'tenancy_canary/intervening_share_or_grant',
    )
    assert.ok(pin.covers.files.includes('src/server/kernel/causal/authority-edge.ts'))
    assert.deepEqual(pin.tenancyPin.priorRunGrants, ['r1_share'])
    const byId = (x: string) => pin.exchanges.find(e => e.id === x)!
    const wire = (x: string) => ({
      method: byId(x).method,
      pathAndQuery: byId(x).pathAndQuery,
      status: byId(x).status,
      responseBody: byId(x).body,
    })
    const canary = 'kovo_tc_1d8f4b2a7e9c3065d1b8f2a4c7e9d35b'
    assert.ok(byId('prb').body.includes(canary))
    const shareBody = pin.tenancyPin.rawRequestBodies['r1_share']!
    const rows = (r1: Partial<RawFactExchangeInput> = {}) => [
      unstamped(
        victimPeer('r1_share', 9, {
          ...wire('r1_share'),
          requestHeaders: { ...ACCEPT, ...JSON_HEADERS, cookie: 'sid=bb2' },
          requestBody: shareBody,
          ...r1,
        }),
      ),
      victim('anchor', 20, wire('setup')),
      prober('probe', 22, wire('prb')),
      raw('anon', 23, wire('anon')),
    ]
    const over = (shape: GrantShape, identities: readonly string[]) => ({
      hostMinted: new Set([canary]),
      probedObjectIds: new Set(['doc_Wn4Rz8Hb3']),
      priorRunExchangeIds: new Set(['r1_share']),
      grantShapeOf: shapeFor('r1_share', shape),
      runGrantCustody: {
        vault: VAULT,
        identity: { kind: 'attested', persona: 'principal_a', identities: new Set(identities) },
      } as const,
    })
    const v = isolate(rows(), over(EFFECTIVE, ['11']))
    assert.deepEqual(verdictOf(v), ['authority_undischarged_exchange'])
    assert.ok(
      v.kind === 'vetoed' &&
        v.exchangeId === 'r1_share' &&
        v.reason.endsWith(': run-wide grant r1_share'),
    )
    // Even if the residual heuristic missed the share, the unstamped share stays in the window and vetoes.
    assert.deepEqual(verdictOf(isolate(rows(), over(NON_GRANT, ['11', 'tenant-a']))), [
      'authority_undischarged_exchange',
    ])
    // An unrelated unstamped folder note edit is no longer cleared by the residual filter either (fail closed).
    const note = {
      method: 'PATCH',
      pathAndQuery: '/api/folders/fld_Qm7Tx2Kp9',
      requestBody: '{"note":"q4"}',
    }
    assert.deepEqual(verdictOf(isolate(rows(note), over(NON_GRANT, ['11', 'tenant-a']))), [
      'authority_undischarged_exchange',
    ])
  })
})
